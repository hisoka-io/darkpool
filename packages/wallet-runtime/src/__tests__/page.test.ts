import { MessageChannel } from "node:worker_threads";
import { Wallet } from "ethers";
import { describe, expect, it } from "vitest";
import {
  type AccountSigner,
  link,
  type Port,
  serveWallet,
  type WalletCalls,
  type WalletProgress,
} from "../client/browser.js";
import { openPageWallet, type PageWallet } from "../client/page.js";
import { FakeWallet } from "../fake/index.js";
import { PAYOUT, relayerOn } from "./fixtures/simCalls.js";
import { exitsOn, FEE } from "./fixtures/simExits.js";
import {
  SIM_TOKEN,
  SimChain,
  SimNode,
  type SimOptions,
} from "./fixtures/simPool.js";
import { openSimCalls, SIM_HUSD } from "./fixtures/simWallet.js";

interface Page {
  readonly chain: SimChain;
  readonly wallet: PageWallet;
  readonly told: WalletProgress[];
  readonly signer: Wallet;
  /** Makes the worker fail the way a browser reports it. */
  readonly crash: (message: string) => void;
}

/** A page with its wallet across a real thread channel, on the simulated pool. */
async function openPage(pool: SimOptions = {}, relayed = false): Promise<Page> {
  const chain = await SimChain.start(pool);
  const { port1, port2 } = new MessageChannel();
  serveWallet(
    async ({ progress }) => {
      const { wallet, told } = await openSimCalls(chain, {
        noAccount: true,
        ...(relayed
          ? { submitter: relayerOn(chain), paid: exitsOn(chain).route }
          : {}),
      });
      told.push = (...at) => {
        at.forEach(progress);
        return at.length;
      };
      return { wallet, close: () => undefined };
    },
    port1 as unknown as Port,
  );
  let crash = (_: string): void => undefined;
  const signer = new Wallet(
    Wallet.createRandom().privateKey,
    new SimNode(chain),
  );
  chain.mint(SIM_TOKEN, signer.address, 1_000n);
  const told: WalletProgress[] = [];
  const port = port2 as unknown as Port;
  const wallet = await openPageWallet({
    phrase: "",
    signer,
    progress: (at) => told.push(at),
    worker: {
      postMessage: (m) => port.postMessage(m),
      terminate: () => {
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
  return { chain, wallet, told, signer, crash: (m) => crash(m) };
}

describe("a page and its wallet in a worker", () => {
  it("shields, pays and cashes out; the page's account sends, and amounts, dates and progress arrive whole", async () => {
    const { chain, wallet, told, signer } = await openPage({
      instant: 0n,
      daily: 10_000n,
    });
    expect(wallet.account).toBe(signer.address);
    expect(wallet.spendsBy).toBe("wallet");
    expect(wallet.tokens).toEqual([SIM_HUSD]);
    await wallet.shield("hUSD", 100n);
    chain.time += 86_400n;
    await wallet.pay("hUSD", 30n, await wallet.newAddress());
    const out = await wallet.cashOut("hUSD", 20n, PAYOUT);
    expect(out).toMatchObject({ status: "queued", payout: { value: 20n } });
    if (out.status === "queued") expect(out.until).toBeInstanceOf(Date);
    expect((await wallet.balance()).tokens[0].total).toBe(80n);
    expect(await wallet.pending()).toBeNull();
    expect(new Set(chain.sent.map((t) => t.from))).toEqual(
      new Set([signer.address]),
    );
    expect(told).toContainEqual({ step: "proving", action: "transfer" });
    await wallet.close();
  });

  it("the wallet's errors arrive as themselves, and a declined transaction is told as one", async () => {
    const { wallet, signer, chain } = await openPage({ depositCap: 100n });
    await expect(wallet.shield("hUSD", 101n)).rejects.toMatchObject({
      name: "ClientError",
      code: "ABOVE_LIMIT",
      message: "ABOVE_LIMIT: one deposit carries at most 0.0001 hUSD",
      context: { limit: "deposit", max: "100" },
    });
    signer.sendTransaction = () =>
      Promise.reject(Object.assign(new Error("no"), { code: 4001 }));
    await expect(wallet.shield("hUSD", 10n)).rejects.toMatchObject({
      code: "DECLINED",
    });
    expect(chain.sent).toEqual([]);
    await wallet.close();
  });

  it("the account connected last counts, however long an earlier one takes to answer", async () => {
    const { wallet, signer } = await openPage();
    const late = Wallet.createRandom().address;
    const slow: AccountSigner = {
      provider: signer.provider,
      getAddress: () =>
        new Promise((resolve) => setTimeout(() => resolve(late), 100)),
      sendTransaction: () => Promise.reject(new Error("not this one")),
    };
    const first = wallet.connect(slow);
    await wallet.connect(null);
    await first;
    expect(wallet.account).toBeNull();
    const second = wallet.connect(slow);
    await wallet.connect(signer);
    await second;
    expect(wallet.account).toBe(signer.address);
    await wallet.shield("hUSD", 1n);
    await wallet.close();
  });

  it("an account connected while a call runs counts from the next call", async () => {
    const { chain, wallet, signer } = await openPage();
    const other = new Wallet(
      Wallet.createRandom().privateKey,
      new SimNode(chain),
    );
    chain.mint(SIM_TOKEN, other.address, 50n);
    let switched: Promise<void> | null = null;
    const slow: AccountSigner = {
      provider: signer.provider,
      getAddress: () => signer.getAddress(),
      sendTransaction: async (tx) => {
        switched ??= wallet.connect(other);
        await switched;
        return signer.sendTransaction(tx);
      },
    };
    await wallet.connect(slow);
    await wallet.shield("hUSD", 40n);
    expect(wallet.account).toBe(other.address);
    expect(chain.sent.map((t) => t.from)).toEqual([
      signer.address,
      signer.address,
    ]);
    await wallet.shield("hUSD", 50n);
    expect(chain.sent.at(-1)?.from).toBe(other.address);
    await wallet.close();
  });

  it("a worker that dies fails the call in flight and every later one", async () => {
    const { wallet, crash } = await openPage();
    const running = wallet.balance();
    crash("out of memory");
    await expect(running).rejects.toThrow(/out of memory/);
    await expect(wallet.balance()).rejects.toMatchObject({ code: "CONFIG" });
  });
});

describe("a worker that goes silent", () => {
  const silent = (): {
    worker: Parameters<typeof openPageWallet>[0]["worker"];
    ended: () => boolean;
  } => {
    let ended = false;
    return {
      ended: () => ended,
      worker: {
        postMessage: () => undefined,
        addEventListener: () => undefined,
        terminate: () => {
          ended = true;
        },
      },
    };
  };

  it("is ended and told, also when it never opened the wallet", async () => {
    const { worker, ended } = silent();
    await expect(
      openPageWallet({
        phrase: "",
        worker,
        heartbeat: { everyMs: 10, silentMs: 50 },
      }),
    ).rejects.toMatchObject({
      code: "CONFIG",
      sentence: expect.stringMatching(/does not answer/) as string,
    });
    expect(ended()).toBe(true);
  });

  it("is told from one that works on a long call", async () => {
    const { port1, port2 } = new MessageChannel();
    const slow = link(
      port1 as unknown as Port,
      () => new Promise((resolve) => setTimeout(() => resolve("done"), 300)),
    );
    let lost = false;
    const page = link(port2 as unknown as Port, () => null, {
      everyMs: 10,
      silentMs: 50,
      lost: () => {
        lost = true;
      },
    });
    expect(await page.ask("anything")).toBe("done");
    expect(lost).toBe(false);
    slow.break(new Error("over"));
    port1.close();
    port2.close();
  });
});

/** What a page may count on, held to the wallet, to the wallet in a worker and to the stand-in alike. */
const SAME: Record<
  string,
  () => Promise<{ wallet: WalletCalls; told: WalletProgress[] }>
> = {
  "the wallet": async () => {
    const chain = await SimChain.start({ depositCap: 1_000_000_000n });
    return openSimCalls(chain, {
      submitter: relayerOn(chain),
      paid: exitsOn(chain).route,
    });
  },
  "the wallet in a worker": async () => {
    const page = await openPage({ depositCap: 1_000_000_000n }, true);
    page.chain.mint(SIM_TOKEN, page.signer.address, 10_000_000_000n);
    return page;
  },
  "the stand-in": () => {
    const told: WalletProgress[] = [];
    const wallet = new FakeWallet({
      tokens: [SIM_HUSD],
      stepMs: 0,
      spendsBy: "relayer",
      fee: FEE,
      progress: (at) => told.push(at),
    });
    return Promise.resolve({ wallet, told });
  },
};

describe("the calls a page makes", () => {
  it.each(Object.keys(SAME))(
    "answer and refuse the same way: %s",
    async (who: string) => {
      const { wallet, told } = await SAME[who]();
      const usd = 1_000_000n;
      expect(wallet.tokens).toEqual([SIM_HUSD]);
      expect(wallet.spendsBy).toBe("relayer");
      expect(wallet.account).toMatch(/^0x/);
      expect(await wallet.pending()).toBeNull();
      const to = await wallet.newAddress();
      expect(to).toMatch(/^hiso1[a-z0-9]+$/);
      expect(await wallet.newAddress()).not.toBe(to);
      const sent = await wallet.shield("hUSD", 100n * usd);
      expect(sent.txHash).toMatch(/^0x[0-9a-f]{64}$/);
      expect(sent.transactions).toBe(2);
      const { tokens, servedBy } = await wallet.balance();
      expect(tokens).toEqual([
        { ...SIM_HUSD, total: 100n * usd, inOneTransaction: 100n * usd },
      ]);
      expect(servedBy).toBe("logs");
      const out = await wallet.cashOut("hUSD", 20n * usd, PAYOUT);
      expect(out.status).toBe("paid");
      for (const [call, code] of [
        [() => wallet.shield("hUSD", 1_001n * usd), "ABOVE_LIMIT"],
        [() => wallet.pay("hUSD", 81n * usd, to), "INSUFFICIENT_FUNDS"],
        [() => wallet.pay("hUSD", 0n, to), "BAD_INPUT"],
        [() => wallet.pay("hBTC", 1n, to), "BAD_INPUT"],
        [() => wallet.pay("hUSD", 1n, PAYOUT), "BAD_INPUT"],
        [() => wallet.cashOut("hUSD", 1n, to), "BAD_INPUT"],
      ] as const)
        await expect(call()).rejects.toMatchObject({
          name: "ClientError",
          code,
        });
      const running = wallet.pay("hUSD", 1n, to);
      await expect(wallet.pay("hUSD", 1n, to)).rejects.toMatchObject({
        code: "ACTION_OPEN",
      });
      expect((await running).txHash).toMatch(/^0x/);
      expect(wallet.feeToken).toEqual(SIM_HUSD);
      const { token, fee, max } = await wallet.estimateFee("cashOut");
      expect([token, fee, max]).toEqual([SIM_HUSD, FEE, 9n]);
      expect(
        await wallet.cashOutWithFee("hUSD", 10n * usd, PAYOUT, max),
      ).toMatchObject({ status: "paid", fee: FEE });
      expect((await wallet.payWithFee("hUSD", 1n, to, max)).fee).toBe(FEE);
      expect(told).toContainEqual({
        step: "fee",
        token: SIM_TOKEN,
        amount: FEE,
      });
      for (const [call, code] of [
        [
          () => wallet.cashOutWithFee("hUSD", 1n, PAYOUT, FEE - 1n),
          "FEE_TOO_HIGH",
        ],
        [
          () => wallet.payWithFee("hUSD", 81n * usd, to, max),
          "INSUFFICIENT_FUNDS",
        ],
        [() => wallet.payWithFee("hUSD", 1n, PAYOUT, max), "BAD_INPUT"],
        [() => wallet.cashOutWithFee("hUSD", 1n, PAYOUT, 0n), "BAD_INPUT"],
      ] as const)
        await expect(call()).rejects.toMatchObject({
          name: "ClientError",
          code,
        });
      const steps = told.map((t) => t.step);
      for (const step of [
        "reading",
        "approving",
        "proving",
        "sending",
        "confirming",
      ])
        expect(steps).toContain(step);
      await wallet.connect(null);
      expect(wallet.account).toBeNull();
      await expect(wallet.shield("hUSD", 1n)).rejects.toMatchObject({
        code: "NO_ACCOUNT",
      });
    },
  );
});

describe("the stand-in", () => {
  it("takes a fee from another call than the relayer's, and knows wallets without exits", async () => {
    const wallet = new FakeWallet({
      holds: { hUSD: 108n },
      stepMs: 0,
      fee: 7n,
      account: null,
    });
    await wallet.cashOutWithFee("hUSD", 40n, PAYOUT, 9n);
    expect((await wallet.balance()).tokens[0].total).toBe(61n);
    wallet.leaveOpen();
    await wallet.cashOutWithFee("hUSD", 40n, PAYOUT, 9n).catch(() => undefined);
    wallet.settle(true);
    expect(await wallet.pending()).toMatchObject({ status: "landed", fee: 7n });
    wallet.leaveOpen();
    await wallet.cashOutWithFee("hUSD", 1n, PAYOUT, 9n).catch(() => undefined);
    expect((await wallet.sendPending()).fee).toBe(7n);
    expect((await wallet.balance()).tokens[0].total).toBe(6n);
    await expect(
      wallet.cashOutWithFee("hUSD", 1n, PAYOUT, 9n),
    ).rejects.toMatchObject({ code: "INSUFFICIENT_FUNDS" });
    const plain = new FakeWallet({ stepMs: 0, feeToken: null });
    expect(plain.feeToken).toBeNull();
    await expect(plain.estimateFee()).rejects.toMatchObject({ code: "CONFIG" });
  });

  it("fails when told, and leaves an action open until it is settled", async () => {
    const wallet = new FakeWallet({ holds: { hUSD: 50n }, stepMs: 0 });
    wallet.fail("DECLINED");
    await expect(wallet.cashOut("hUSD", 5n, PAYOUT)).rejects.toMatchObject({
      code: "DECLINED",
    });
    for (const landed of [false, true]) {
      wallet.leaveOpen();
      await expect(wallet.cashOut("hUSD", 5n, PAYOUT)).rejects.toMatchObject({
        code: "UNCONFIRMED",
      });
      await expect(wallet.cashOut("hUSD", 5n, PAYOUT)).rejects.toMatchObject({
        code: "ACTION_OPEN",
      });
      expect((await wallet.pending())?.status).toBe("waiting");
      wallet.settle(landed);
      expect((await wallet.pending())?.status).toBe(
        landed ? "landed" : "expired",
      );
      expect(await wallet.pending()).toBeNull();
    }
    expect((await wallet.balance()).tokens[0].total).toBe(45n);
    wallet.leaveOpen();
    await wallet.cashOut("hUSD", 5n, PAYOUT).catch(() => undefined);
    wallet.settle(true);
    await expect(wallet.cashOut("hUSD", 5n, PAYOUT)).rejects.toMatchObject({
      code: "EARLIER_LANDED",
    });
    await wallet.cashOut("hUSD", 5n, PAYOUT);
    wallet.fail("ABOVE_LIMIT");
    await expect(wallet.cashOut("hUSD", 5n, PAYOUT)).rejects.toMatchObject({
      sentence: expect.stringMatching(/at most/) as string,
      context: {
        limit: "daily",
        max: expect.stringMatching(/^\d+$/) as string,
      },
    });
    for (let i = 0; i < 20; i++) await wallet.newAddress();
    await expect(wallet.newAddress()).rejects.toMatchObject({
      code: "ADDRESS_LIMIT",
    });
    wallet.receive("hUSD", 7n);
    await wallet.newAddress();
    await wallet.close();
    wallet.fail("CHAIN_STATE");
    await expect(wallet.balance()).rejects.toMatchObject({
      code: "CHAIN_STATE",
    });
    wallet.fail("UNCONFIRMED");
    await expect(wallet.cashOut("hUSD", 5n, PAYOUT)).rejects.toMatchObject({
      code: "UNCONFIRMED",
    });
    wallet.settle(true);
    await expect(wallet.sendPending()).rejects.toMatchObject({
      code: "EARLIER_LANDED",
      context: { txHash: expect.stringMatching(/^0x/) as string },
    });
    const steps: string[] = [];
    const poor = new FakeWallet({
      holds: { hUSD: 100n },
      accountHolds: { hUSD: 3n },
      stepMs: 0,
      progress: (at) => steps.push(at.step),
    });
    await expect(poor.shield("hUSD", 4n)).rejects.toMatchObject({
      code: "INSUFFICIENT_FUNDS",
    });
    poor.prepare("merging");
    expect((await poor.balance()).tokens[0].inOneTransaction).toBe(50n);
    expect((await poor.cashOut("hUSD", 60n, PAYOUT)).transactions).toBe(4);
    expect(steps).toEqual(
      expect.arrayContaining(["preparing", "saving-root", "confirming"]),
    );
    await poor.connect(null);
    await expect(poor.cashOut("hUSD", 1n, PAYOUT)).rejects.toMatchObject({
      code: "NO_ACCOUNT",
    });
    const slow = new FakeWallet({
      holds: { hUSD: 9_000_000n },
      stepMs: 0,
      instant: 1,
    });
    expect((await slow.cashOut("hUSD", 2_000_000n, PAYOUT)).status).toBe(
      "queued",
    );
  });
});
