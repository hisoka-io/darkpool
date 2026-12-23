import { Wallet } from "ethers";
import { describe, expect, it } from "vitest";
import type { ClientProver, HowlWallet } from "../client/index.js";
import { MemoryStore } from "../store/memoryStore.js";
import type { PoolCall, SubmissionOutcome } from "../submit/ports.js";
import {
  PAYOUT,
  RELAYER,
  saveRoot,
  shielded,
  total,
} from "./fixtures/simCalls.js";
import {
  SIM_TOKEN,
  SimChain,
  type SimNode,
  simProver,
} from "./fixtures/simPool.js";
import {
  approveData,
  openSimCalls,
  OTHER_PHRASE,
  PURSE,
} from "./fixtures/simWallet.js";

const KEY = `0x${"55".repeat(32)}`;
const LOST: SubmissionOutcome = {
  status: "unknown",
  detail: "the relayer's answer was lost",
  resumeToken: null,
};
const BUSY: SubmissionOutcome = {
  status: "not-sent",
  stage: "relayer",
  detail: "busy: later",
};
const SPENT: SubmissionOutcome = {
  status: "not-sent",
  stage: "relayer",
  detail: "NullifierAlreadySpent",
  errorName: "NullifierAlreadySpent",
};
const said = (o: Promise<unknown>): Promise<string> =>
  o.then(
    (v) => JSON.stringify(v, (_, x) => (typeof x === "bigint" ? `${x}` : x)),
    (e: Error) => e.message,
  );
const paidOut = (chain: SimChain, to = PAYOUT): bigint =>
  chain.balanceOf(SIM_TOKEN, to);

/** What the guide tells a visitor to do after a call failed: ask pending(), and ask again only when nothing is known. */
async function followUp(wallet: HowlWallet, again: () => Promise<unknown>) {
  const told = await wallet.pending();
  if (told?.status === "waiting" || told?.status === "landed")
    return `pending: ${told.status}`;
  return `pending: ${told?.status ?? null}, asked again: ${await said(again())}`;
}

/** Real proofs differ from one another, also over one statement. */
const randomProofs = {
  runsOn: simProver.runsOn,
  ...Object.fromEntries(
    (["deposit", "transfer", "split", "join", "withdraw"] as const).map((n) => [
      n,
      async (w: never) => ({
        ...(await (
          simProver[n] as (w: never) => ReturnType<ClientProver["split"]>
        )(w)),
        proof: crypto.getRandomValues(new Uint8Array(32)),
      }),
    ]),
  ),
} as unknown as ClientProver;

/** An honest relayer that is busy at first and lands everything after. */
const refusesOnce = async (
  call: PoolCall,
  chain: SimChain,
  turn: number,
): Promise<SubmissionOutcome> =>
  turn === 1
    ? BUSY
    : {
        status: "included",
        txHash: await chain.submit(RELAYER, call.to, call.data),
        blockNumber: chain.head,
      };

/** Two notes (100 and 50) under a saved root, and a relayer the test speaks for. */
async function twoNotes(
  submit: (
    call: PoolCall,
    chain: SimChain,
    turn: number,
  ) => Promise<SubmissionOutcome>,
) {
  const chain = await SimChain.start();
  let turn = 0;
  const opened = await openSimCalls(chain, {
    store: new MemoryStore(),
    key: KEY,
    prover: randomProofs,
    submitter: {
      sender: "relayer",
      submit: (call) => submit(call, chain, ++turn),
    },
  });
  await opened.wallet.shield("hUSD", 100n);
  await opened.wallet.shield("hUSD", 50n);
  await saveRoot(chain);
  return { chain, ...opened };
}

/** Holds the first request `which` picks until `open` is called. */
function holdRequest(
  node: SimNode,
  which: (method: string, params: readonly unknown[]) => boolean,
) {
  let reach = (): void => undefined;
  let open = (): void => undefined;
  const reached = new Promise<void>((r) => (reach = r));
  const opened = new Promise<void>((r) => (open = r));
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
  return { reached, open: () => open() };
}

describe("a visitor who does what the wallet says", () => {
  it("1a pays once when the relayer landed the call and answers that its note is spent", async () => {
    const { chain, wallet } = await twoNotes(async (call, chain, turn) => {
      const txHash = await chain.submit(RELAYER, call.to, call.data);
      return turn === 1
        ? SPENT
        : { status: "included", txHash, blockNumber: chain.head };
    });
    const answer = await said(wallet.cashOut("hUSD", 40n, PAYOUT));
    console.log(
      `${answer}\nasked 40, paid out ${paidOut(chain)}; pending()`,
      await said(wallet.pending()),
    );
    expect(paidOut(chain)).toBe(40n);
  });

  it("1b pays once when the refused call lands while its retry is on the way", async () => {
    let late: PoolCall | null = null;
    const { chain, wallet } = await twoNotes(async (call, chain, turn) => {
      if (turn === 1) {
        late = call;
        return BUSY;
      }
      if (late !== null) {
        const first: PoolCall = late;
        late = null;
        await chain.submit(RELAYER, first.to, first.data);
        return SPENT;
      }
      return {
        status: "included",
        txHash: await chain.submit(RELAYER, call.to, call.data),
        blockNumber: chain.head,
      };
    });
    const first = await said(wallet.cashOut("hUSD", 40n, PAYOUT));
    const second = await said(wallet.cashOut("hUSD", 40n, PAYOUT));
    console.log(
      `${first}\n${second}\nasked 40, paid out ${paidOut(chain)}; pending()`,
      await said(wallet.pending()),
    );
    expect(paidOut(chain)).toBe(40n);
  });

  it("2 hears of one landed cash out once, and the next one goes through", async () => {
    const { chain, wallet } = await twoNotes(refusesOnce);
    const other = Wallet.createRandom().address;
    console.log("refused:", await said(wallet.cashOut("hUSD", 40n, PAYOUT)));
    console.log("again:  ", await said(wallet.cashOut("hUSD", 40n, PAYOUT)));
    const next = await said(wallet.cashOut("hUSD", 10n, other));
    console.log("another, to someone else:", next);
    console.log(`${other} holds ${paidOut(chain, other)}`);
    expect(next).toMatch(/"paid"/);
  });

  it("2b pending() is silent after a retry was told as paid", async () => {
    const { chain, wallet } = await twoNotes(refusesOnce);
    const payee = await openSimCalls(chain, { phrase: OTHER_PHRASE });
    const to = await payee.wallet.newAddress();
    console.log("refused:", await said(wallet.pay("hUSD", 30n, to)));
    console.log("again:  ", await said(wallet.pay("hUSD", 30n, to)));
    const told = await wallet.pending();
    console.log("pending():", told);
    expect(told).toBeNull();
  });

  it("3 shields once while a slow pending() is on the way", async () => {
    const chain = await SimChain.start();
    const { wallet, own, reads, account } = await openSimCalls(chain, {
      key: KEY,
      store: new MemoryStore(),
    });
    // A first shield is dropped by its node and expires.
    chain.holdTransactions = true;
    await chain.submit(account, SIM_TOKEN, approveData(100n));
    await chain.release();
    console.log("first:", await said(wallet.shield("hUSD", 100n)));
    chain.pending.splice(0);
    chain.holdTransactions = false;
    chain.mine(200);
    const slow = holdRequest(
      reads,
      (method, [tag]) =>
        method === "eth_getBlockByNumber" && String(tag).startsWith("0x"),
    );
    const poll = said(wallet.pending());
    await slow.reached;
    const signer = new Wallet(KEY, own);
    await wallet.connect({
      provider: own,
      getAddress: () => signer.getAddress(),
      sendTransaction: async (tx) => {
        // The node answers while the visitor confirms in the account.
        if (tx.to !== SIM_TOKEN) {
          slow.open();
          await poll;
        }
        return signer.sendTransaction(tx);
      },
    });
    const before = chain.balanceOf(SIM_TOKEN, account);
    const answer = await said(wallet.shield("hUSD", 100n));
    console.log("second:", answer);
    const next = /txHash/.test(answer)
      ? ""
      : await followUp(wallet, () => wallet.shield("hUSD", 100n));
    console.log("the poll said:", await poll);
    const taken = before - chain.balanceOf(SIM_TOKEN, account);
    console.log(`${next}\nasked to shield 100, the account paid ${taken}`);
    expect(taken).toBe(100n);
  });

  it("4 is told right by a device whose clock runs an hour ahead", async () => {
    const chain = await SimChain.start();
    const { wallet, own } = await openSimCalls(chain, {
      key: KEY,
      clock: () => Number(chain.time) + 3_600,
    });
    const signer = new Wallet(KEY, own);
    const pause = (ms: number) => new Promise((r) => setTimeout(r, ms));
    await wallet.connect({
      provider: own,
      getAddress: () => signer.getAddress(),
      sendTransaction: async (tx) => {
        if (tx.to === SIM_TOKEN) return signer.sendTransaction(tx);
        await pause(100);
        throw Object.assign(new Error("no"), { code: 4001 });
      },
    });
    const answer = await said(wallet.shield("hUSD", 5n));
    await pause(300);
    console.log(answer);
    console.log("the visitor declined; pending():", await wallet.pending());
    console.log("shield again:", await said(wallet.shield("hUSD", 5n)));
    expect(answer).toMatch(/^DECLINED/);
  });

  it("5 can shield after twenty proofs that were not made", async () => {
    const chain = await SimChain.start();
    const store = new MemoryStore();
    let broken = true;
    const prover: ClientProver = {
      ...simProver,
      deposit: (w) =>
        broken
          ? Promise.reject(new Error("out of memory"))
          : simProver.deposit(w),
    };
    const { wallet } = await openSimCalls(chain, { key: KEY, store, prover });
    for (let i = 0; i < 20; i++)
      expect(await said(wallet.shield("hUSD", 5n))).toMatch(/^PROVER/);
    broken = false;
    chain.mine(20_000);
    const later = await openSimCalls(chain, { key: KEY, store });
    const answer = await said(later.wallet.shield("hUSD", 5n));
    console.log("67 hours and a reload later:", answer);
    expect(answer).toMatch(/txHash/);
  });

  it("6 can take everything out while payers hold twenty unpaid addresses", async () => {
    const { chain, wallet } = await shielded([100n, 7n], {}, {});
    const friend = await openSimCalls(chain, { phrase: OTHER_PHRASE });
    const mine = friend.wallet;
    await mine.balance();
    for (const amount of [30n, 20n, 10n])
      await wallet.pay("hUSD", amount, await mine.newAddress());
    // The own address has gathered once before.
    await mine.cashOut("hUSD", 45n, PAYOUT);
    for (;;) {
      const next = await said(mine.newAddress());
      if (!next.startsWith('"hiso1')) break;
    }
    await wallet.pay("hUSD", 7n, await friendAddress(mine));
    const answer = await said(mine.cashOut("hUSD", await total(mine), PAYOUT));
    console.log(`holds ${await total(mine)}; cash out of all: ${answer}`);
    expect(answer).toMatch(/"paid"/);
  });

  it("6b can gather after twenty tries the relayer refused", async () => {
    const chain = await SimChain.start();
    let up = true;
    const submitter = {
      sender: "relayer" as const,
      submit: async (call: PoolCall): Promise<SubmissionOutcome> =>
        up
          ? {
              status: "included",
              txHash: await chain.submit(RELAYER, call.to, call.data),
              blockNumber: chain.head,
            }
          : BUSY,
    };
    const payer = await openSimCalls(chain, { phrase: OTHER_PHRASE });
    const { wallet } = await openSimCalls(chain, { submitter });
    await payer.wallet.shield("hUSD", 100n);
    await wallet.balance();
    const pay = async (v: bigint) =>
      payer.wallet.pay("hUSD", v, await wallet.newAddress());
    await pay(10n);
    await pay(10n);
    await wallet.cashOut("hUSD", 15n, PAYOUT);
    await pay(10n);
    await saveRoot(chain);
    up = false;
    for (let i = 0; i < 22; i++) {
      const no = await said(wallet.cashOut("hUSD", 15n, PAYOUT));
      if (i === 0 || i > 18) console.log(i, no);
    }
    up = true;
    chain.mine(20_000);
    const answer = await said(wallet.cashOut("hUSD", 15n, PAYOUT));
    console.log(`holds ${await total(wallet)}; relayer is back: ${answer}`);
    console.log("newAddress():", await said(wallet.newAddress()));
    expect(answer).toMatch(/"paid"/);
  });

  it("8 is not told a shield landed by the hash of another transaction", async () => {
    const chain = await SimChain.start();
    const { wallet, own, account } = await openSimCalls(chain, { key: KEY });
    const signer = new Wallet(KEY, own);
    await wallet.connect({
      provider: own,
      getAddress: () => signer.getAddress(),
      sendTransaction: async (tx) =>
        tx.to === SIM_TOKEN
          ? signer.sendTransaction(tx)
          : {
              // A smart account: its operation failed inside a transaction that went through.
              hash: await chain.submit(RELAYER, SIM_TOKEN, approveData(1n)),
            },
    });
    const answer = await said(wallet.shield("hUSD", 5n));
    console.log(
      `${answer}; the account paid ${PURSE - chain.balanceOf(SIM_TOKEN, account)}`,
    );
    console.log("pending():", await wallet.pending());
    expect(answer).not.toMatch(/^\{/);
  });

  it("10 is told that a shield landed when the store fails right after", async () => {
    const chain = await SimChain.start();
    const { account } = await openSimCalls(chain, { key: KEY });
    const failures: string[] = [];
    for (let at = 1; at < 14; at++) {
      let writes = 0;
      const store = new MemoryStore();
      const setMany = store.setMany.bind(store);
      let armed = false;
      store.setMany = (rows) =>
        armed && ++writes === at
          ? Promise.reject(new Error("QuotaExceededError"))
          : setMany(rows);
      const { wallet } = await openSimCalls(chain, { key: KEY, store });
      const before = chain.balanceOf(SIM_TOKEN, account);
      armed = true;
      const answer = await said(wallet.shield("hUSD", 100n));
      const next = /txHash/.test(answer)
        ? ""
        : await followUp(wallet, () => wallet.shield("hUSD", 100n));
      const taken = before - chain.balanceOf(SIM_TOKEN, account);
      console.log(at, answer.slice(0, 90), "|", next.slice(0, 90), "|", taken);
      if (taken !== 100n) failures.push(`write ${at}: paid ${taken}`);
    }
    expect(failures).toEqual([]);
  });

  it("7 is not told landed for a payment the chain took back", async () => {
    const chain = await SimChain.start();
    const { wallet, reads, own } = await openSimCalls(chain, {
      key: KEY,
      store: new MemoryStore(),
      submitter: {
        sender: "relayer",
        submit: async (call) => {
          chain.holdTransactions = true;
          await chain.submit(RELAYER, call.to, call.data);
          return LOST;
        },
      },
    });
    await wallet.shield("hUSD", 100n);
    await saveRoot(chain);
    const replay = [...chain.sent];
    expect(await said(wallet.cashOut("hUSD", 40n, PAYOUT))).toMatch(/^UNCONF/);
    chain.holdTransactions = false;
    await chain.release();
    // Another call sees it land, and keeps the news for pending().
    console.log("shield:", await said(wallet.shield("hUSD", 5n)));
    const fork = await SimChain.start();
    fork.mint(SIM_TOKEN, wallet.account ?? "", PURSE);
    for (const tx of replay) await fork.submit(tx.from, tx.to, tx.data);
    fork.mine(3);
    for (const node of [reads, own] as { chain: SimChain }[]) node.chain = fork;
    const first = await wallet.pending();
    console.log("the chain dropped it; pending():", first?.call, first?.status);
    fork.mine(400);
    const later = [await wallet.pending(), await wallet.pending()];
    console.log(
      "80 minutes later:",
      later.map((p) => (p === null ? null : `${p.call} ${p.status}`)),
      `paid out ${paidOut(fork)}`,
    );
    expect(first?.status).not.toBe("landed");
  });

  it("9 is not told expired while a one-block reorg can still land it", async () => {
    const chain = await SimChain.start();
    const { wallet, reads, own } = await openSimCalls(chain, {
      key: KEY,
      store: new MemoryStore(),
    });
    await wallet.shield("hUSD", 100n);
    await wallet.shield("hUSD", 50n);
    await saveRoot(chain);
    const replay = [...chain.sent];
    chain.holdTransactions = true;
    expect(await said(wallet.cashOut("hUSD", 40n, PAYOUT))).toMatch(/^UNCONF/);
    const [held] = chain.pending;
    const open = await wallet.pending();
    if (open?.status !== "waiting") throw new Error("not waiting");
    const expiry = BigInt(open.expiresAt.getTime()) / 1_000n;
    chain.mine(Number((expiry - chain.time) / 12n) + 1);
    const told = await wallet.pending();
    console.log(`the head is ${chain.time - expiry} s past it:`, told?.status);
    // The last two blocks are replaced by one that carries it, in the last second it may.
    const fork = await SimChain.start();
    fork.mint(SIM_TOKEN, wallet.account ?? "", PURSE);
    for (const tx of replay) await fork.submit(tx.from, tx.to, tx.data);
    fork.mine(Number((expiry - fork.time) / 12n) - 1);
    await fork.submit(held.from, held.to, held.data);
    for (const node of [reads, own] as { chain: SimChain }[]) node.chain = fork;
    fork.mine(1);
    const again =
      told?.status === "expired"
        ? await said(wallet.cashOut("hUSD", 40n, PAYOUT))
        : "";
    console.log(`asked again: ${again}\nasked 40, paid out ${paidOut(fork)}`);
    expect(told?.status).toBe("waiting");
  });
});

/** An address that was given out before: the first unpaid one, as a payer still has it. */
async function friendAddress(wallet: HowlWallet): Promise<string> {
  const { encodeAddress } = await import("@hisoka/wallets/keys");
  const state = await wallet.client.sync();
  return encodeAddress((await wallet.client.nextAddress(state)).address);
}
