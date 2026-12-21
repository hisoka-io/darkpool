import { MessageChannel } from "node:worker_threads";
import { BrowserProvider, Wallet } from "ethers";
import { describe, expect, it } from "vitest";
import { DARK_POOL_INTERFACE } from "../abi.js";
import { type Port, serveWallet } from "../client/browser.js";
import { openPageWallet, type PageWallet } from "../client/page.js";
import { MemoryStore } from "../store/memoryStore.js";
import type { RuntimeStore } from "../store/runtimeStore.js";
import { relayerOn, saveRoot, total } from "./fixtures/simCalls.js";
import {
  SIM_CHAIN_ID,
  SIM_POOL,
  SIM_TOKEN,
  SimChain,
  SimNode,
} from "./fixtures/simPool.js";
import { openSimCalls } from "./fixtures/simWallet.js";

type Json = Record<string, unknown>;
interface Request {
  readonly method: string;
  readonly params?: readonly unknown[];
}
type Hook = (request: Request, go: () => Promise<unknown>) => Promise<unknown>;

/** A browser wallet extension over the simulated chain: `hook` stands between the page and it. */
class Extension {
  readonly address = Wallet.createRandom().address;
  readonly asked: string[] = [];
  hook: Hook = (_, go) => go();

  constructor(private readonly chain: SimChain) {
    chain.mint(SIM_TOKEN, this.address, 1_000n);
  }

  request = (r: Request): Promise<unknown> => {
    this.asked.push(r.method);
    return this.hook(r, () => this.#answer(r));
  };

  async #answer({ method, params = [] }: Request): Promise<unknown> {
    switch (method) {
      case "eth_accounts":
      case "eth_requestAccounts":
        return [this.address];
      case "eth_sendTransaction": {
        const tx = params[0] as { to: string; data: string };
        return this.chain.submit(this.address, tx.to, tx.data);
      }
      case "eth_getTransactionByHash": {
        const receipt = (await this.chain.rpc("eth_getTransactionReceipt", [
          params[0],
        ])) as Json | null;
        return receipt === null
          ? null
          : {
              hash: params[0],
              blockNumber: receipt.blockNumber,
              blockHash: receipt.blockHash,
              transactionIndex: "0x0",
              type: "0x2",
              from: this.address,
              to: SIM_POOL,
              gas: "0xf4240",
              gasPrice: "0x1",
              maxFeePerGas: "0x1",
              maxPriorityFeePerGas: "0x1",
              nonce: "0x0",
              value: "0x0",
              input: "0x",
              chainId: `0x${SIM_CHAIN_ID.toString(16)}`,
              signature: {
                r: `0x${"11".repeat(32)}`,
                s: `0x${"11".repeat(32)}`,
                yParity: 0,
              },
            };
      }
      default:
        return this.chain.rpc(method, params);
    }
  }
}

interface Page {
  readonly chain: SimChain;
  readonly extension: Extension;
  readonly wallet: PageWallet;
  readonly reads: SimNode;
  readonly lines: readonly string[];
  readonly crash: (message: string) => void;
  readonly terminated: () => boolean;
}

/** The documented page: a `BrowserProvider` over the extension, the wallet across a real thread channel. */
async function openPage(
  options: Parameters<typeof openSimCalls>[1] = {},
  chain?: SimChain,
): Promise<Page> {
  const pool = chain ?? (await SimChain.start());
  const { port1, port2 } = new MessageChannel();
  const inside: { reads?: SimNode; lines?: string[] } = {};
  serveWallet(
    async ({ progress }) => {
      const opened = await openSimCalls(pool, { noAccount: true, ...options });
      opened.told.push = (...at) => {
        at.forEach(progress);
        return at.length;
      };
      inside.reads = opened.reads;
      inside.lines = opened.lines;
      return { wallet: opened.wallet, close: () => undefined };
    },
    port1 as unknown as Port,
  );
  const extension = new Extension(pool);
  let crash = (_: string): void => undefined;
  let ended = false;
  const port = port2 as unknown as Port;
  const provider = new BrowserProvider(extension, "any");
  provider.pollingInterval = 5;
  const wallet = await openPageWallet({
    phrase: "",
    signer: await provider.getSigner(),
    worker: {
      postMessage: (m) => port.postMessage(m),
      terminate: () => {
        ended = true;
        port1.close();
        port2.close();
      },
      addEventListener: (
        type: string,
        listener: (event: { data: unknown; message?: string }) => void,
      ) => {
        if (type === "message") port.addEventListener("message", listener);
        else crash = (message) => listener({ data: null, message });
      },
    },
  });
  return {
    chain: pool,
    extension,
    wallet,
    reads: inside.reads as SimNode,
    lines: inside.lines as string[],
    crash: (m) => crash(m),
    terminated: () => ended,
  };
}

/** The rig's receipt limit is 400 ms and its polls 1 ms: a call with no answer after this long has no limit. */
const LONG_MS = 4_000;
async function ends(work: Promise<unknown>, ms = LONG_MS): Promise<string> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  return Promise.race([
    work.then(
      () => "ok",
      (cause: { code?: unknown; message?: string }) =>
        String(cause.code ?? cause.message),
    ),
    new Promise<string>((done) => {
      timer = setTimeout(() => done(`nothing in ${ms} ms`), ms);
    }),
  ]).finally(() => clearTimeout(timer));
}

const never = (): Promise<never> => new Promise(() => undefined);
const isDeposit = (r: Request): boolean => {
  const { data } = (r.params?.[0] ?? {}) as { data?: string };
  return (
    data !== undefined &&
    DARK_POOL_INTERFACE.parseTransaction({ data })?.name === "deposit"
  );
};
const revert = (data: string): Error =>
  Object.assign(new Error("execution reverted"), { code: 3, data });

describe("a page's account over a browser wallet extension", () => {
  it("shields, pays and cashes out", async () => {
    const { wallet } = await openPage();
    await wallet.shield("hUSD", 100n);
    await wallet.pay("hUSD", 30n, await wallet.newAddress());
    await wallet.cashOut("hUSD", 20n, Wallet.createRandom().address);
    expect((await wallet.balance()).tokens[0].total).toBe(80n);
  });

  it("the pool's refusal keeps its name across the worker", async () => {
    const { wallet, extension } = await openPage();
    extension.hook = (r, go) =>
      r.method === "eth_call" && isDeposit(r)
        ? Promise.reject(
            revert(
              DARK_POOL_INTERFACE.encodeErrorResult("EntryAboveDepositCap", [
                SIM_TOKEN,
                1n,
                10n,
              ]),
            ),
          )
        : go();
    expect(await ends(wallet.shield("hUSD", 10n))).toBe("ABOVE_LIMIT");
  });

  it("an approval the account's node shows a moment later costs a retry and no error", async () => {
    const { wallet, extension } = await openPage();
    let late = 1;
    extension.hook = (r, go) =>
      r.method === "eth_call" && isDeposit(r) && late-- > 0
        ? Promise.reject(
            revert(
              DARK_POOL_INTERFACE.encodeErrorResult(
                "SafeERC20FailedOperation",
                [SIM_TOKEN],
              ),
            ),
          )
        : go();
    expect(await ends(wallet.shield("hUSD", 10n))).toBe("ok");
  });

  it("a send the extension refuses because the visitor disconnected leaves nothing in flight", async () => {
    const { wallet, extension, chain } = await openPage();
    extension.hook = (r, go) =>
      r.method === "eth_sendTransaction" && isDeposit(r)
        ? Promise.reject(
            Object.assign(
              new Error(
                "The requested account and/or method has not been authorized by the user.",
              ),
              { code: 4100 },
            ),
          )
        : go();
    const refused = await ends(wallet.shield("hUSD", 10n));
    extension.hook = (_, go) => go();
    expect(chain.sent.length).toBe(1);
    expect({ refused, next: await ends(wallet.shield("hUSD", 10n)) }).toEqual({
      refused: expect.not.stringMatching("UNCONFIRMED"),
      next: "ok",
    });
  });

  it("a shield ends when the visitor's extension moves to another network right after signing", async () => {
    const { wallet, extension, chain } = await openPage();
    let moved = false;
    extension.hook = async (r, go) => {
      if (moved) {
        if (r.method === "eth_chainId") return "0x1";
        if (r.method === "eth_getTransactionByHash") return null;
        if (r.method === "eth_getTransactionReceipt") return null;
      }
      const answer = await go();
      if (r.method === "eth_sendTransaction" && isDeposit(r)) moved = true;
      return answer;
    };
    const told = await ends(wallet.shield("hUSD", 10n), 8_000);
    expect(chain.leafCount).toBe(2);
    expect(told).not.toMatch(/nothing in/);
  });

  it("a shield ends when the extension stops answering, and the wallet can be used again", async () => {
    const { wallet, extension } = await openPage();
    extension.hook = (r, go) =>
      r.method === "eth_call" && isDeposit(r) ? never() : go();
    const stuck = await ends(wallet.shield("hUSD", 10n));
    extension.hook = (_, go) => go();
    const next = await ends(wallet.shield("hUSD", 10n));
    expect({ stuck, next }).toEqual({
      stuck: expect.not.stringMatching("nothing in"),
      next: "ok",
    });
  });

  it("an approval that landed is found although the node missed one request", async () => {
    const { wallet, extension, chain } = await openPage();
    let sent = false;
    let missed = false;
    extension.hook = async (r, go) => {
      if (sent && !missed && r.method === "eth_blockNumber") {
        missed = true;
        throw new Error("Failed to fetch");
      }
      const answer = await go();
      // The hash is back once the extension shows the transaction; the wallet then waits for the receipt.
      if (r.method === "eth_getTransactionByHash") sent = true;
      return answer;
    };
    const quiet = (): void => undefined;
    process.on("unhandledRejection", quiet);
    const told = await ends(wallet.shield("hUSD", 10n));
    process.off("unhandledRejection", quiet);
    expect({ missed, approvals: chain.sent.length > 0, told }).toEqual({
      missed: true,
      approvals: true,
      told: "ok",
    });
  });
});

describe("the worker and its page", () => {
  it("a page can close a wallet whose worker failed, so the next worker can open it", async () => {
    const page = await openPage();
    page.crash("boom");
    await ends(page.wallet.close());
    expect(page.terminated()).toBe(true);
  });
});

describe("a call always ends", () => {
  it("a balance does, when the file of older rows never arrives", async () => {
    const { wallet } = await openSimCalls(await SimChain.start(), {
      rows: never,
    });
    expect(await ends(wallet.balance())).not.toMatch(/nothing in/);
  });

  it("a payment does, when the relayer never answers", async () => {
    const chain = await SimChain.start();
    const honest = relayerOn(chain);
    let away = false;
    const { wallet } = await openSimCalls(chain, {
      submitter: {
        sender: "relayer",
        submit: (...call) => (away ? never() : honest.submit(...call)),
      },
    });
    await wallet.shield("hUSD", 100n);
    const to = await wallet.newAddress();
    away = true;
    expect(await ends(wallet.pay("hUSD", 10n, to))).not.toMatch(/nothing in/);
  });
});

describe("calls that overlap", () => {
  it("two addresses asked for at once differ", async () => {
    const { wallet } = await openSimCalls(await SimChain.start());
    const [a, b] = await Promise.all([
      wallet.newAddress(),
      wallet.newAddress(),
    ]);
    expect(b).not.toBe(a);
  });

  it("a slow pending() about the last action does not forget the next one", async () => {
    const chain = await SimChain.start();
    const store = new MemoryStore();
    const reads = new SimNode(chain);
    const { wallet } = await openSimCalls(chain, { store, provider: reads });
    await wallet.shield("hUSD", 100n);
    await wallet.shield("hUSD", 50n);
    await saveRoot(chain);

    chain.holdTransactions = true;
    const lost = await ends(
      wallet.cashOut("hUSD", 10n, Wallet.createRandom().address),
    );
    expect(lost).toBe("UNCONFIRMED");
    chain.holdTransactions = false;
    await chain.release();
    await saveRoot(chain);

    // One poll of pending() waits on one slow request, after it read the row.
    let slow = 1;
    let answer = (): void => undefined;
    const real = reads._send.bind(reads);
    reads._send = async (p) => {
      if ([p].flat()[0].method === "eth_getLogs" && slow-- > 0)
        await new Promise<void>((go) => {
          answer = go;
        });
      return real(p);
    };
    const first = wallet.pending();
    await new Promise((go) => setTimeout(go, 50));
    expect((await wallet.pending())?.status).toBe("landed");

    chain.holdTransactions = true;
    const next = wallet.cashOut("hUSD", 20n, Wallet.createRandom().address);
    const told = ends(next);
    while (chain.pending.length === 0)
      await new Promise((go) => setTimeout(go, 5));
    answer();
    expect(await ends(first)).toBe("ok");
    // The page reloads while the second cash out waits for its block.
    const after = await openSimCalls(chain, { store });
    expect(await after.wallet.pending()).toMatchObject({ status: "waiting" });
    await told;
  });
});

describe("while a transaction waits for its block", () => {
  it("the page hears that it is confirming, and a reload finds its hash", async () => {
    const chain = await SimChain.start();
    const store = new MemoryStore();
    const { wallet, told } = await openSimCalls(chain, {
      store,
      receiptTimeoutMs: 3_000,
    });
    await wallet.shield("hUSD", 100n);
    await saveRoot(chain);
    chain.holdTransactions = true;
    told.length = 0;
    const out = ends(
      wallet.cashOut("hUSD", 10n, Wallet.createRandom().address),
    );
    while (chain.pending.length === 0)
      await new Promise((go) => setTimeout(go, 5));
    await new Promise((go) => setTimeout(go, 100));
    const last = told.at(-1)?.step;
    const after = await openSimCalls(chain, { store });
    const waiting = await after.wallet.pending();
    expect({ last, hash: waiting?.txHash }).toEqual({
      last: "confirming",
      hash: chain.pending[0].hash,
    });
    await out;
  });
});

describe("two read nodes", () => {
  it("a first node that stands still gives way to the spare", async () => {
    const chain = await SimChain.start();
    const provider = new SimNode(chain);
    const spare = new SimNode(chain);
    const { wallet } = await openSimCalls(chain, { provider, spare });
    const stuck = `0x${chain.head.toString(16)}`;
    provider.fault = {
      rewrite: (method, answer) =>
        method === "eth_blockNumber" ? stuck : answer,
    };
    await wallet.shield("hUSD", 100n);
    expect(await ends(total(wallet))).toBe("ok");
    expect(spare.seen.length).toBeGreaterThan(0);
  });
});

describe("a full disk", () => {
  it("does not stop a balance: the stored rows only save time", async () => {
    const chain = await SimChain.start();
    chain.mine(200);
    const held = new MemoryStore();
    const store: RuntimeStore = {
      get: (key) => held.get(key),
      set: (key, value) => held.set(key, value),
      setMany: (entries) =>
        entries.some(([key]) => key.includes(".logs."))
          ? Promise.reject(
              new DOMException("the quota is full", "QuotaExceededError"),
            )
          : held.setMany(entries),
    };
    const { wallet } = await openSimCalls(chain, { store });
    expect(await ends(wallet.balance())).toBe("ok");
  });
});
