import { Wallet } from "ethers";
import { describe, expect, it } from "vitest";
import type { AccountSigner } from "../client/index.js";
import { MemoryStore } from "../store/memoryStore.js";
import type { SubmissionOutcome, SubmitterPort } from "../submit/ports.js";
import {
  calls,
  PAYOUT,
  RELAYER,
  relayerOn,
  saveRoot,
  shielded,
  total,
} from "./fixtures/simCalls.js";
import { SIM_TOKEN, SimChain } from "./fixtures/simPool.js";
import {
  approveData,
  openSimCalls,
  OTHER_PHRASE,
  PURSE,
} from "./fixtures/simWallet.js";

const KEY = `0x${"44".repeat(32)}`;
const THIRD_PHRASE = "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong";
const LOST: SubmissionOutcome = {
  status: "unknown",
  detail: "the relayer's answer was lost",
  resumeToken: null,
};
const said = (o: Promise<unknown>): Promise<string> =>
  o.then(
    (v) => JSON.stringify(v, (_, x) => (typeof x === "bigint" ? `${x}` : x)),
    (e: Error) => e.message,
  );

describe("what the wallet says is what happened", () => {
  it("a wallet is not locked by an action that landed in a block that took another's place", async () => {
    const chain = await SimChain.start();
    const store = new MemoryStore();
    const submitter: SubmitterPort = {
      sender: "relayer",
      submit: async (call) => {
        // The block the wallet read last is replaced by one of the same height that carries the action.
        chain.head -= 1;
        chain.time -= 12n;
        await chain.submit(RELAYER, call.to, call.data);
        return LOST;
      },
    };
    const { wallet } = await openSimCalls(chain, { store, submitter });
    await wallet.shield("hUSD", 100n);
    await saveRoot(chain);
    chain.mine();
    console.log(await said(wallet.cashOut("hUSD", 40n, PAYOUT)));
    console.log(`paid out ${chain.balanceOf(SIM_TOKEN, PAYOUT)}`);
    chain.mine(20_000);
    const later = await openSimCalls(chain, { store, submitter });
    const answers = [
      await said(later.wallet.pending()),
      await said(later.wallet.cashOut("hUSD", 10n, PAYOUT)),
      await said(later.wallet.shield("hUSD", 10n)),
      await said(later.wallet.sendPending()),
    ];
    console.log(`67 hours later:\n  ${answers.join("\n  ")}`);
    // The cash out may have been told as landed at once; then nothing is pending.
    expect(answers[0]).toMatch(/landed|^null$/);
    for (const answer of answers)
      expect(answer).not.toMatch(/^NODE_INCOMPLETE|^ACTION_OPEN/);
  });

  it("a cash out is not told as landed because another one from the same note landed", async () => {
    const chain = await SimChain.start();
    await (await openSimCalls(chain)).wallet.shield("hUSD", 100n);
    await saveRoot(chain);
    const [alice, bob] = [1, 2].map(() => Wallet.createRandom().address);
    const phone = await openSimCalls(chain, {
      submitter: relayerOn(chain),
      store: new MemoryStore(),
    });
    const laptop = await openSimCalls(chain, {
      store: new MemoryStore(),
      submitter: {
        sender: "relayer",
        submit: async (call) => {
          await phone.wallet.cashOut("hUSD", 40n, alice);
          await chain.submit(RELAYER, call.to, call.data);
          return LOST;
        },
      },
    });
    const answer = await said(laptop.wallet.cashOut("hUSD", 40n, bob));
    const held = chain.balanceOf(SIM_TOKEN, bob);
    console.log(`the laptop is told ${answer}; bob holds ${held}`);
    expect(answer.includes('"paid"')).toBe(held === 40n);
  });

  it("a payment is not told as landed because another one from the same note landed", async () => {
    const chain = await SimChain.start();
    const phone = await openSimCalls(chain, {
      submitter: relayerOn(chain),
      store: new MemoryStore(),
    });
    const to: Record<string, string> = {};
    const laptop = await openSimCalls(chain, {
      store: new MemoryStore(),
      submitter: {
        sender: "relayer",
        submit: async (call) => {
          await phone.wallet.pay("hUSD", 30n, to.alice);
          await chain.submit(RELAYER, call.to, call.data);
          return LOST;
        },
      },
    });
    await laptop.wallet.balance();
    await phone.wallet.balance();
    await phone.wallet.shield("hUSD", 100n);
    await saveRoot(chain);
    const alice = await openSimCalls(chain, { phrase: OTHER_PHRASE });
    const bob = await openSimCalls(chain, { phrase: THIRD_PHRASE });
    to.alice = await alice.wallet.newAddress();
    const answer = await said(
      laptop.wallet.pay("hUSD", 30n, await bob.wallet.newAddress()),
    );
    const held = await total(bob.wallet);
    console.log(`the laptop is told ${answer}; bob holds ${held}`);
    expect(answer.startsWith("{")).toBe(held === 30n);
  });

  it("a call whose account never answers ends when its action has expired", async () => {
    const chain = await SimChain.start();
    const { wallet, own, account } = await openSimCalls(chain, { key: KEY });
    await chain.submit(account, SIM_TOKEN, approveData(1_000n));
    await wallet.connect({
      provider: own,
      getAddress: () => Promise.resolve(account),
      sendTransaction: () => new Promise(() => undefined),
    });
    void said(wallet.shield("hUSD", 1n));
    while ((await wallet.pending()) === null)
      await new Promise((resolve) => setTimeout(resolve, 20));
    // The row is written just before the account is asked.
    await new Promise((resolve) => setTimeout(resolve, 200));
    chain.mine(200);
    console.log("pending():", (await wallet.pending())?.status);
    await new Promise((resolve) => setTimeout(resolve, 500));
    await wallet.connect(new Wallet(KEY, own));
    const answer = await said(wallet.shield("hUSD", 1n));
    console.log("the next shield:", answer);
    expect(answer).not.toMatch(/^ACTION_OPEN/);
  });

  it("a reload while a transaction waits for its block still knows its hash", async () => {
    const chain = await SimChain.start();
    const store = new MemoryStore();
    const { wallet, account } = await openSimCalls(chain, {
      store,
      key: KEY,
      receiptTimeoutMs: 5_000,
    });
    await chain.submit(account, SIM_TOKEN, approveData(1_000n));
    chain.holdTransactions = true;
    void said(wallet.shield("hUSD", 1n));
    while (chain.pending.length === 0)
      await new Promise((resolve) => setTimeout(resolve, 5));
    await new Promise((resolve) => setTimeout(resolve, 500));
    const reloaded = await openSimCalls(chain, { store, key: KEY });
    const open = await reloaded.wallet.pending();
    console.log("after a reload:", open);
    expect(open?.txHash).toBe(chain.pending[0].hash);
  });

  it("twenty declined shields do not end shielding", async () => {
    const chain = await SimChain.start();
    const store = new MemoryStore();
    const { wallet, account, own } = await openSimCalls(chain, {
      store,
      key: KEY,
    });
    await chain.submit(account, SIM_TOKEN, approveData(1_000n));
    const signer = new Wallet(KEY, own);
    await wallet.connect({
      provider: own,
      getAddress: () => signer.getAddress(),
      sendTransaction: () =>
        Promise.reject(Object.assign(new Error("no"), { code: 4001 })),
    });
    for (let i = 0; i < 20; i++)
      expect(await said(wallet.shield("hUSD", 1n))).toMatch(/^DECLINED/);
    await wallet.connect(signer);
    console.log("willing now:", await said(wallet.shield("hUSD", 1n)));
    chain.mine(20_000);
    const later = await openSimCalls(chain, { store, key: KEY });
    await later.wallet.pending();
    const answer = await said(later.wallet.shield("hUSD", 1n));
    console.log("67 hours and a reload later:", answer);
    expect(answer).toMatch(/txHash/);
  }, 120_000);

  it("cashes out everything when the money came in nine payments", async () => {
    const { chain, wallet } = await shielded([900n]);
    const payee = await openSimCalls(chain, { phrase: OTHER_PHRASE });
    await payee.wallet.balance();
    for (let i = 0; i < 9; i++)
      await wallet.pay("hUSD", 10n, await payee.wallet.newAddress());
    const before = chain.sent.length;
    const answer = await said(payee.wallet.cashOut("hUSD", 90n, PAYOUT));
    console.log(
      `${chain.sent.length - before} transactions sent, then: ${answer}`,
    );
    console.log(
      "asked again:",
      await said(payee.wallet.cashOut("hUSD", 90n, PAYOUT)),
    );
    console.log(calls(chain).slice(before).join(" "));
    expect(chain.balanceOf(SIM_TOKEN, PAYOUT)).toBe(90n);
  }, 120_000);

  it("cashes out everything when it was shielded in nine parts", async () => {
    const { chain, wallet } = await shielded(
      Array.from({ length: 9 }, () => 10n),
    );
    const before = chain.sent.length;
    const answer = await said(wallet.cashOut("hUSD", 90n, PAYOUT));
    console.log(
      `${chain.sent.length - before} transactions sent, then: ${answer}`,
    );
    expect(chain.balanceOf(SIM_TOKEN, PAYOUT)).toBe(90n);
  }, 120_000);

  it("sendPending() is a way out while the relayer gives no answer", async () => {
    const chain = await SimChain.start();
    const { wallet } = await openSimCalls(chain, {
      submitter: {
        sender: "relayer",
        submit: () => new Promise(() => undefined),
      },
    });
    await wallet.shield("hUSD", 100n);
    await saveRoot(chain);
    void said(wallet.cashOut("hUSD", 40n, PAYOUT));
    while ((await wallet.pending()) === null)
      await new Promise((resolve) => setTimeout(resolve, 20));
    console.log("pending():", (await wallet.pending())?.status);
    await new Promise((resolve) => setTimeout(resolve, 2_000));
    const answer = await said(wallet.sendPending());
    console.log("sendPending():", answer);
    expect(answer).toMatch(/txHash/);
  });

  it("a queued cash out told by EARLIER_LANDED still names its release", async () => {
    const chain = await SimChain.start({ instant: 0n, daily: 10_000n });
    const { wallet } = await openSimCalls(chain, {
      submitter: relayerOn(chain),
    });
    await wallet.shield("hUSD", 100n);
    await saveRoot(chain);
    chain.time += 86_400n;
    const late = await openSimCalls(chain, {
      submitter: {
        sender: "relayer",
        submit: async (call) => {
          chain.holdTransactions = true;
          await chain.submit(RELAYER, call.to, call.data);
          return LOST;
        },
      },
    });
    expect(await said(late.wallet.cashOut("hUSD", 40n, PAYOUT))).toMatch(
      /^UNCONFIRMED/,
    );
    chain.holdTransactions = false;
    await chain.release();
    const answer = await late.wallet
      .cashOut("hUSD", 40n, PAYOUT)
      .catch((e: Error & { context: unknown }) => ({
        message: e.message,
        context: e.context,
      }));
    console.log(answer, "pending():", await late.wallet.pending());
    expect(chain.balanceOf(SIM_TOKEN, PAYOUT)).toBe(0n);
    expect(JSON.stringify(answer)).toMatch(/queue/i);
  });

  it("a shield goes out from the account that was asked, also when another one connects at once", async () => {
    const chain = await SimChain.start();
    const { wallet, account, own } = await openSimCalls(chain, { key: KEY });
    const other = Wallet.createRandom().connect(own);
    chain.mint(SIM_TOKEN, other.address, PURSE);
    const shield = said(wallet.shield("hUSD", 40n));
    while (own.count("eth_call") === 0)
      await new Promise((resolve) => setTimeout(resolve, 1));
    await wallet.connect(other as unknown as AccountSigner);
    await shield;
    console.log(
      `asked while ${account} was connected; paid by it ${PURSE - chain.balanceOf(SIM_TOKEN, account)}, by the other ${PURSE - chain.balanceOf(SIM_TOKEN, other.address)}`,
    );
    expect(chain.balanceOf(SIM_TOKEN, account)).toBe(PURSE - 40n);
  });

  it("an account that refuses before it signs does not lock the wallet", async () => {
    const chain = await SimChain.start();
    const { wallet, own, account } = await openSimCalls(chain, { key: KEY });
    await chain.submit(account, SIM_TOKEN, approveData(1_000n));
    // EIP-1193: 4100 the account is not authorised, 4900 disconnected, 4901 not connected to that chain.
    for (const code of [4100, 4900, 4901, -32_602, -32_002]) {
      await wallet.connect({
        provider: own,
        getAddress: () => Promise.resolve(account),
        sendTransaction: () =>
          Promise.reject(Object.assign(new Error("refused"), { code })),
      });
      const answer = await said(wallet.shield("hUSD", 1n));
      console.log(code, answer, "pending():", await wallet.pending());
      expect(answer).not.toMatch(/^UNCONFIRMED/);
    }
  });

  it("news that a reorg took back is taken back", async () => {
    const store = new MemoryStore();
    const { chain, wallet, reads, own } = await shielded(
      [100n],
      {},
      {
        store,
        key: KEY,
      },
    );
    await saveRoot(chain);
    const fork = await SimChain.start();
    fork.mint(SIM_TOKEN, wallet.account ?? "", PURSE);
    for (const tx of chain.sent) await fork.submit(tx.from, tx.to, tx.data);
    const answer = await said(wallet.cashOut("hUSD", 40n, PAYOUT));
    fork.mine(3);
    const held = [reads, own] as { chain: SimChain }[];
    for (const node of held) node.chain = fork;
    const pending = await wallet.pending();
    console.log(
      `told ${answer}; after the reorg paid out ${fork.balanceOf(SIM_TOKEN, PAYOUT)}, the wallet holds ${await total(wallet)}, pending() says`,
      pending,
    );
    expect(pending).not.toBeNull();
  });

  it("two addresses asked for at once differ", async () => {
    const { wallet } = await shielded([1n]);
    const [a, b] = await Promise.all([
      wallet.newAddress(),
      wallet.newAddress(),
    ]);
    expect(a).not.toBe(b);
  });
});

describe("what holds", () => {
  it("lands in the last second it may, and waits until then", async () => {
    const { chain, wallet } = await shielded([100n]);
    await saveRoot(chain);
    chain.holdTransactions = true;
    expect(await said(wallet.cashOut("hUSD", 40n, PAYOUT))).toMatch(
      /^UNCONFIRMED/,
    );
    const open = await wallet.pending();
    if (open?.status !== "waiting") throw new Error("not waiting");
    const expiry = BigInt(open.expiresAt.getTime()) / 1_000n;
    chain.time = expiry - 12n;
    await chain.release();
    expect(chain.time).toBe(expiry);
    expect(chain.balanceOf(SIM_TOKEN, PAYOUT)).toBe(40n);
    expect((await wallet.pending())?.status).toBe("landed");
  });

  it("nothing is sent when the store fails before the row is written", async () => {
    const { chain } = await shielded([100n]);
    await saveRoot(chain);
    const store = new MemoryStore();
    const { wallet } = await openSimCalls(chain, { store });
    await wallet.balance();
    const sent = chain.sent.length;
    store.setMany = () => Promise.reject(new Error("QuotaExceededError"));
    expect(await said(wallet.cashOut("hUSD", 40n, PAYOUT))).toMatch(/Quota/);
    expect(chain.sent).toHaveLength(sent);
  });

  it("two browsers that shield at once keep every coin", async () => {
    const chain = await SimChain.start();
    const phone = await openSimCalls(chain, { store: new MemoryStore() });
    const laptop = await openSimCalls(chain, { store: new MemoryStore() });
    for (const w of [phone, laptop])
      await chain.submit(w.account, SIM_TOKEN, approveData(1_000n));
    chain.holdTransactions = true;
    await Promise.all([
      said(phone.wallet.shield("hUSD", 100n)),
      said(laptop.wallet.shield("hUSD", 70n)),
    ]);
    chain.holdTransactions = false;
    await chain.release();
    expect((await phone.wallet.pending())?.status).toBe("landed");
    expect(await total(phone.wallet)).toBe(170n);
    await saveRoot(chain);
    await phone.wallet.cashOut("hUSD", 170n, PAYOUT);
    expect(chain.balanceOf(SIM_TOKEN, PAYOUT)).toBe(170n);
  });
});
