import { MessageChannel } from "node:worker_threads";
import { Interface, Wallet } from "ethers";
import { describe, expect, it } from "vitest";
import { DARK_POOL_INTERFACE } from "../abi.js";
import { type Port, serveWallet, type WalletCalls } from "../client/browser.js";
import { openPageWallet } from "../client/page.js";
import { PAYOUT, saveRoot } from "./fixtures/simCalls.js";
import { SIM_TOKEN, SimChain, SimNode } from "./fixtures/simPool.js";
import { openSimCalls } from "./fixtures/simWallet.js";

const LIMITS = new Interface([
  "error DailyOutflowLimitReached(address asset, uint256 remaining, uint256 nextWindowAt)",
]);

/** The same wallet and the same account, on the page's own thread or in a worker. */
const WHERE: Record<
  string,
  (chain: SimChain, signer: Wallet) => Promise<WalletCalls>
> = {
  "on the page": async (chain, signer) => {
    const { wallet } = await openSimCalls(chain, { noAccount: true });
    await wallet.connect(signer);
    return wallet;
  },
  "in a worker": (chain, signer) => {
    const { port1, port2 } = new MessageChannel();
    serveWallet(
      async () => {
        const { wallet } = await openSimCalls(chain, { noAccount: true });
        return { wallet, close: () => undefined };
      },
      port1 as unknown as Port,
    );
    const port = port2 as unknown as Port;
    return openPageWallet({
      phrase: "",
      signer,
      worker: {
        postMessage: (m) => port.postMessage(m),
        terminate: () => port1.close(),
        addEventListener: (
          type: string,
          listener: (event: { data: unknown; message?: string }) => void,
        ) => {
          if (type === "message") port.addEventListener("message", listener);
        },
      },
    });
  },
};

describe.each(Object.keys(WHERE))("the pool's refusal, %s", (where: string) => {
  const world = async () => {
    const chain = await SimChain.start();
    const node = new SimNode(chain);
    const signer = new Wallet(Wallet.createRandom().privateKey, node);
    chain.mint(SIM_TOKEN, signer.address, 1_000n);
    const wallet = await WHERE[where](chain, signer);
    await wallet.shield("hUSD", 100n);
    await saveRoot(chain);
    return { chain, node, wallet };
  };
  const refuseOnce = (
    node: SimNode,
    data: string,
    times: number,
  ): (() => number) => {
    let refused = 0;
    node.fault = {
      refuse: (method, params) => {
        const call = (params[0] ?? {}) as { data?: string };
        if (
          method !== "eth_call" ||
          call.data === undefined ||
          DARK_POOL_INTERFACE.parseTransaction({ data: call.data })?.name !==
            "withdraw" ||
          refused >= times
        )
          return null;
        refused++;
        return Object.assign(new Error("execution reverted"), {
          code: 3,
          data,
        });
      },
    };
    return () => refused;
  };

  it("is told as the limit it is when the limit moved while proving", async () => {
    const { node, wallet } = await world();
    refuseOnce(
      node,
      LIMITS.encodeErrorResult("DailyOutflowLimitReached", [SIM_TOKEN, 0n, 1n]),
      1,
    );
    const answer = await wallet
      .cashOut("hUSD", 40n, PAYOUT)
      .catch((e: Error) => e.message);
    console.log(where, answer);
    expect(answer).toMatch(/^ABOVE_LIMIT/);
  });

  it("is tried again when the account's node is a block behind", async () => {
    const { chain, node, wallet } = await world();
    refuseOnce(node, DARK_POOL_INTERFACE.encodeErrorResult("InvalidRoot"), 1);
    const answer = await wallet
      .cashOut("hUSD", 40n, PAYOUT)
      .catch((e: Error) => e.message);
    console.log(where, answer);
    expect(chain.balanceOf(SIM_TOKEN, PAYOUT)).toBe(40n);
  });
});
