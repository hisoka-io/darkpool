import { Wallet } from "ethers";
import { describe, expect, it } from "vitest";
import type { PendingAction } from "../client/index.js";
import { MemoryStore } from "../store/memoryStore.js";
import type { RuntimeStore } from "../store/runtimeStore.js";
import type { SubmissionOutcome, SubmitterPort } from "../submit/ports.js";
import {
  calls,
  PAYOUT,
  RELAYER,
  saveRoot,
  shielded,
  total,
} from "./fixtures/simCalls.js";
import {
  SIM_QUEUE,
  SIM_TOKEN,
  SimChain,
  type SimNode,
} from "./fixtures/simPool.js";
import {
  approveData,
  openSimCalls,
  OTHER_PHRASE,
} from "./fixtures/simWallet.js";

const KEY = `0x${"33".repeat(32)}`;
const LOST: SubmissionOutcome = {
  status: "unknown",
  detail: "the relayer's answer was lost",
  resumeToken: null,
};

/** A relayer that lands every call and says what `answer` makes of it. */
const relayer = (
  chain: SimChain,
  answer: (landed: SubmissionOutcome) => SubmissionOutcome = (o) => o,
): SubmitterPort => ({
  sender: "relayer",
  submit: async (call) =>
    answer({
      status: "included",
      txHash: await chain.submit(RELAYER, call.to, call.data),
      blockNumber: chain.head,
    }),
});

/** Holds the first request `which` picks until `open` is called. */
function holdRequest(
  node: SimNode,
  which: (method: string, params: readonly unknown[]) => boolean,
): { readonly reached: Promise<void>; open(): void } {
  let reach = (): void => undefined;
  let open = (): void => undefined;
  const reached = new Promise<void>((resolve) => (reach = resolve));
  const opened = new Promise<void>((resolve) => (open = resolve));
  const answer = node._send.bind(node);
  let held = false;
  node._send = async (payload) => {
    const [first] = [payload].flat();
    if (!held && which(first.method, first.params as readonly unknown[])) {
      held = true;
      reach();
      await opened;
    }
    return answer(payload);
  };
  return { reached, open };
}

const said = (o: Promise<unknown>): Promise<string> =>
  o.then(
    (v) => JSON.stringify(v, (_, x) => (typeof x === "bigint" ? `${x}` : x)),
    (e: Error) => e.message,
  );
const paidOut = (chain: SimChain): bigint => chain.balanceOf(SIM_TOKEN, PAYOUT);

/** A wallet with 100 under a saved root whose relayer lands everything. */
async function relayed(
  answer?: (landed: SubmissionOutcome) => SubmissionOutcome,
  options: { readonly store?: RuntimeStore; readonly key?: string } = {},
) {
  const chain = await SimChain.start();
  const opened = await openSimCalls(chain, {
    store: new MemoryStore(),
    submitter: relayer(chain, answer),
    ...options,
  });
  await opened.wallet.shield("hUSD", 100n);
  await saveRoot(chain);
  return { chain, ...opened };
}

describe("a visitor who does what the wallet says pays once", () => {
  it("a waiting shield sent again takes the tokens once", async () => {
    const chain = await SimChain.start();
    const { wallet, account, own } = await openSimCalls(chain, { key: KEY });
    const signer = new Wallet(KEY, own);
    await wallet.connect({
      provider: own,
      getAddress: () => signer.getAddress(),
      sendTransaction: (tx) =>
        tx.to === SIM_TOKEN
          ? signer.sendTransaction(tx)
          : Promise.reject(Object.assign(new Error("no"), { code: 4001 })),
    });
    // Approved, then declined at the deposit: the approval of 1,000 stays.
    expect(await said(wallet.shield("hUSD", 1_000n))).toMatch(/^DECLINED/);
    await wallet.connect(signer);
    const before = chain.balanceOf(SIM_TOKEN, account);
    chain.holdTransactions = true;
    expect(await said(wallet.shield("hUSD", 100n))).toMatch(/^UNCONFIRMED/);
    expect(await wallet.pending()).toMatchObject({
      call: "shield",
      status: "waiting",
    });
    console.log("sendPending:", await said(wallet.sendPending()));
    await chain.release();
    const taken = before - chain.balanceOf(SIM_TOKEN, account);
    console.log(
      `asked to shield 100, the account paid ${taken}; the wallet holds ${await total(wallet)}`,
    );
    expect(taken).toBe(100n);
  });

  it("a cash out that landed is not reported as a failure when the next read fails", async () => {
    const { chain, wallet, reads } = await relayed();
    let away = false;
    reads.fault = {
      refuse: (method, params) => {
        const f = params[0] as { address?: string[]; fromBlock?: string };
        // The read that asks whether the payout was queued is the first to name the queue.
        if (method === "eth_getLogs" && f.address?.includes(SIM_QUEUE))
          away = true;
        return away ? new Error("connection lost") : null;
      },
    };
    const first = await said(wallet.cashOut("hUSD", 40n, PAYOUT));
    console.log("first answer:", first);
    reads.fault = {};
    const open = await wallet.pending();
    console.log(`paid out ${paidOut(chain)}, pending() says`, open);
    if (open === null && !/landed/.test(first))
      await said(wallet.cashOut("hUSD", 40n, PAYOUT));
    console.log(`after asking again: paid out ${paidOut(chain)}`);
    expect(paidOut(chain)).toBe(40n);
  });

  it("pending() that fails on its last read still tells the result the next time", async () => {
    const { chain, wallet, reads } = await relayed(() => LOST);
    chain.holdTransactions = true;
    expect(await said(wallet.cashOut("hUSD", 40n, PAYOUT))).toMatch(
      /^UNCONFIRMED/,
    );
    await chain.release();
    chain.holdTransactions = false;
    reads.fault = {
      refuse: (method, params) =>
        method === "eth_getLogs" &&
        (params[0] as { address: string[] }).address.includes(SIM_QUEUE)
          ? new Error("connection lost")
          : null,
    };
    console.log("pending() with the node away:", await said(wallet.pending()));
    reads.fault = {};
    const next = await wallet.pending();
    console.log("pending() with the node back:", next);
    if (next === null) await said(wallet.cashOut("hUSD", 40n, PAYOUT));
    console.log(`paid out ${paidOut(chain)}`);
    expect(paidOut(chain)).toBe(40n);
  });

  it("another call does not swallow the news that a payment landed", async () => {
    const { chain, wallet } = await relayed(() => LOST);
    const payee = await openSimCalls(chain, { phrase: OTHER_PHRASE });
    const to = await payee.wallet.newAddress();
    chain.holdTransactions = true;
    expect(await said(wallet.pay("hUSD", 30n, to))).toMatch(/^UNCONFIRMED/);
    await chain.release();
    chain.holdTransactions = false;
    const next = await said(wallet.shield("hUSD", 5n));
    const told = await wallet.pending();
    console.log(`the shield: ${next}\npending() after it:`, told);
    if (told === null && !/landed/.test(next))
      await said(wallet.pay("hUSD", 30n, to));
    const got = await total(payee.wallet);
    console.log(`asked to pay 30, the payee holds ${got}`);
    expect(got).toBe(30n);
  });

  it("sendPending() on an action that has just landed says that it landed", async () => {
    const { chain, wallet } = await relayed(() => LOST);
    const payee = await openSimCalls(chain, { phrase: OTHER_PHRASE });
    const to = await payee.wallet.newAddress();
    chain.holdTransactions = true;
    expect(await said(wallet.pay("hUSD", 30n, to))).toMatch(/^UNCONFIRMED/);
    expect((await wallet.pending())?.status).toBe("waiting");
    await chain.release();
    chain.holdTransactions = false;
    const again = await said(wallet.sendPending());
    const told = await wallet.pending();
    console.log(`sendPending: ${again}\npending():`, told);
    if (told === null && !/^EARLIER_LANDED/.test(again))
      await said(wallet.pay("hUSD", 30n, to));
    const got = await total(payee.wallet);
    console.log(`asked to pay 30, the payee holds ${got}`);
    expect(got).toBe(30n);
  });

  it("a result the page never showed, because it reloaded at that moment, is told after the reload, once", async () => {
    const store = new MemoryStore();
    const chain = await SimChain.start();
    const options = { store, key: KEY, submitter: relayer(chain) };
    const { wallet } = await openSimCalls(chain, options);
    await wallet.shield("hUSD", 100n);
    await saveRoot(chain);
    await wallet.cashOut("hUSD", 40n, PAYOUT);
    const reloaded = await openSimCalls(chain, options);
    expect(await said(reloaded.wallet.cashOut("hUSD", 40n, PAYOUT))).toMatch(
      /^EARLIER_LANDED/,
    );
    expect(paidOut(chain)).toBe(40n);
    await reloaded.wallet.cashOut("hUSD", 40n, PAYOUT);
    await reloaded.wallet.cashOut("hUSD", 10n, PAYOUT);
    expect(paidOut(chain)).toBe(90n);
    const again = await openSimCalls(chain, options);
    expect(await again.wallet.pending()).toMatchObject({ status: "landed" });
    expect(await again.wallet.pending()).toBeNull();
  });

  it("a slow pending() never forgets an action sent after it", async () => {
    const disk = new MemoryStore();
    let closed = false;
    const tab: RuntimeStore = {
      get: (key) => disk.get(key),
      set: (key, value) => tab.setMany([[key, value]]),
      setMany: (rows) =>
        closed ? new Promise(() => undefined) : disk.setMany(rows),
    };
    const { chain, wallet, reads, account } = await relayed(() => LOST, {
      store: tab,
      key: KEY,
    });
    await chain.submit(account, SIM_TOKEN, approveData(50n));
    chain.holdTransactions = true;
    expect(await said(wallet.cashOut("hUSD", 40n, PAYOUT))).toMatch(
      /^UNCONFIRMED/,
    );
    await chain.release();
    // The poll's first log read: stored rows end on a grid, so it may start at the pool's first block.
    const slow = holdRequest(reads, (method) => method === "eth_getLogs");
    const poll = wallet.pending();
    await slow.reached;
    const before = chain.balanceOf(SIM_TOKEN, account);
    void said(wallet.shield("hUSD", 50n)).then((answer) =>
      answer.startsWith("EARLIER_LANDED")
        ? said(wallet.shield("hUSD", 50n))
        : answer,
    );
    while (chain.pending.length === 0)
      await new Promise((resolve) => setTimeout(resolve, 5));
    slow.open();
    console.log("the slow pending():", await poll);
    closed = true;
    const reloaded = await openSimCalls(chain, { store: disk, key: KEY });
    // The cash out's result comes first, told once more since the page reloaded.
    expect(await reloaded.wallet.pending()).toMatchObject({
      call: "cashOut",
      status: "landed",
    });
    const told = await reloaded.wallet.pending();
    console.log("pending() after a reload, the shield still waits:", told);
    await chain.release();
    console.log(
      `the shield landed after all: the account paid ${before - chain.balanceOf(SIM_TOKEN, account)}`,
    );
    expect(told).toMatchObject({ call: "shield", status: "waiting" });
  });

  it("a call the relayer called unsent and landed later is not paid beside its retry", async () => {
    const store = new MemoryStore();
    const chain = await SimChain.start();
    let lies = true;
    const { wallet } = await openSimCalls(chain, {
      store,
      submitter: {
        sender: "relayer",
        submit: async (call) => {
          chain.holdTransactions = lies;
          const txHash = await chain.submit(RELAYER, call.to, call.data);
          chain.holdTransactions = false;
          return lies
            ? { status: "not-sent", stage: "relayer", detail: "busy: later" }
            : { status: "included", txHash, blockNumber: chain.head };
        },
      },
    });
    await wallet.shield("hUSD", 100n);
    await saveRoot(chain);
    console.log(await said(wallet.cashOut("hUSD", 40n, PAYOUT)));
    lies = false;
    await wallet.shield("hUSD", 50n);
    console.log(await said(wallet.cashOut("hUSD", 40n, PAYOUT)));
    await chain.release();
    console.log(`asked to cash out 40, paid out ${paidOut(chain)}`);
    expect(paidOut(chain)).toBe(40n);
  });

  // Not defended: two browsers share no rows, so the second cannot know of the first one's open payment. The page says
  // so: after opening a wallet in a new browser, wait 30 minutes before paying.
  it.fails(
    "a wallet opened from its phrase elsewhere does not pay beside the first one's open payment",
    async () => {
      const chain = await SimChain.start();
      await (await openSimCalls(chain)).wallet.shield("hUSD", 100n);
      const payee = await openSimCalls(chain, { phrase: OTHER_PHRASE });
      const to = await payee.wallet.newAddress();
      const first = await openSimCalls(chain, {
        submitter: relayer(chain, () => LOST),
      });
      await first.wallet.balance();
      await first.wallet.shield("hUSD", 120n);
      await saveRoot(chain);
      chain.holdTransactions = true;
      expect(await said(first.wallet.pay("hUSD", 30n, to))).toMatch(
        /^UNCONFIRMED/,
      );
      const late = chain.pending.splice(0);
      chain.holdTransactions = false;
      const second = await openSimCalls(chain, { submitter: relayer(chain) });
      console.log(
        "pending() in the second browser:",
        await second.wallet.pending(),
      );
      console.log(await said(second.wallet.pay("hUSD", 30n, to)));
      chain.pending.push(...late);
      await chain.release();
      const got = await total(payee.wallet);
      console.log(`asked to pay 30, the payee holds ${got}`);
      expect(got).toBe(30n);
    },
  );

  it("a node that shows a wrong block time once does not free an action still in flight", async () => {
    const { chain, wallet, reads } = await relayed(() => LOST);
    chain.holdTransactions = true;
    expect(await said(wallet.cashOut("hUSD", 40n, PAYOUT))).toMatch(
      /^UNCONFIRMED/,
    );
    reads.fault = {
      rewrite: (method, answer) =>
        method === "eth_getBlockByNumber"
          ? {
              ...(answer as object),
              timestamp: `0x${(chain.time + 7_200n).toString(16)}`,
            }
          : undefined,
    };
    const told: PendingAction | null = await wallet.pending();
    console.log("pending():", told);
    reads.fault = {};
    expect(told?.status).toBe("waiting");
  });
});

describe("what holds", () => {
  it("a retry after a lost answer, a false hash, a replaced transaction and a late answer pays once", async () => {
    const spoken: SubmissionOutcome[] = [
      LOST,
      { status: "included", txHash: `0x${"ab".repeat(32)}`, blockNumber: 1 },
      {
        status: "reverted",
        txHash: `0x${"cd".repeat(32)}`,
        blockNumber: 1,
        reason: "no",
      },
    ];
    for (const answer of spoken) {
      const { chain, wallet } = await relayed(() => answer);
      chain.holdTransactions = true;
      expect(await said(wallet.cashOut("hUSD", 40n, PAYOUT))).toMatch(
        /^UNCONFIRMED/,
      );
      expect(await said(wallet.cashOut("hUSD", 40n, PAYOUT))).toMatch(
        /^ACTION_OPEN/,
      );
      const [held] = chain.pending.splice(0);
      chain.holdTransactions = false;
      await chain.submit(PAYOUT, held.to, held.data);
      expect(await said(wallet.cashOut("hUSD", 40n, PAYOUT))).toMatch(
        /^EARLIER_LANDED/,
      );
      expect(paidOut(chain)).toBe(40n);
    }
  });

  it("two browsers cashing out the same note at once pay out once", async () => {
    const { chain, wallet } = await relayed(() => LOST);
    const other = await openSimCalls(chain, {
      submitter: relayer(chain, () => LOST),
    });
    chain.holdTransactions = true;
    await Promise.all(
      [wallet, other.wallet].map((w) => said(w.cashOut("hUSD", 40n, PAYOUT))),
    );
    expect(chain.pending).toHaveLength(2);
    await chain.release();
    expect(paidOut(chain)).toBe(40n);
    expect(calls(chain).filter((c) => c === "withdraw")).toHaveLength(2);
  });

  it("a transaction dropped by the public account can be sent again and lands once", async () => {
    const { chain, wallet } = await shielded([100n]);
    await saveRoot(chain);
    chain.holdTransactions = true;
    expect(await said(wallet.cashOut("hUSD", 40n, PAYOUT))).toMatch(
      /^UNCONFIRMED/,
    );
    const dropped = chain.pending.splice(0);
    chain.holdTransactions = false;
    await wallet.sendPending();
    expect(await wallet.pending()).toBeNull();
    chain.pending.push(...dropped);
    await chain.release();
    expect(paidOut(chain)).toBe(40n);
    expect(await total(wallet)).toBe(60n);
  });
});
