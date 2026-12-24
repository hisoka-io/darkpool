import { Wallet } from "ethers";
import { describe, expect, it } from "vitest";
import { DARK_POOL_INTERFACE } from "../abi.js";
import { MemoryStore } from "../store/memoryStore.js";
import type { SubmissionOutcome } from "../submit/ports.js";
import {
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
} from "./fixtures/simWallet.js";

const KEY = `0x${"66".repeat(32)}`;
const LOST: SubmissionOutcome = {
  status: "unknown",
  detail: "lost",
  resumeToken: null,
};
const said = (o: Promise<unknown>): Promise<string> =>
  o.then(
    (v) => JSON.stringify(v, (_, x) => (typeof x === "bigint" ? `${x}` : x)),
    (e: Error) => e.message,
  );

describe("edges of what the guide says", () => {
  it("takes out everything that came in 26 payments", async () => {
    const { chain, wallet } = await shielded([900n]);
    const payee = await openSimCalls(chain, { phrase: OTHER_PHRASE });
    await payee.wallet.balance();
    for (let i = 0; i < 26; i++)
      await wallet.pay("hUSD", 3n, await payee.wallet.newAddress());
    let asked = 0;
    let answer = "";
    const from = chain.sent.length;
    while (asked < 6 && !answer.includes('"paid"')) {
      asked++;
      answer = await said(payee.wallet.cashOut("hUSD", 78n, PAYOUT));
      console.log(`ask ${asked}: ${answer.slice(0, 160)}`);
    }
    console.log(
      `${chain.sent.length - from} transactions; paid out ${chain.balanceOf(SIM_TOKEN, PAYOUT)}; left ${await total(payee.wallet)}`,
    );
    expect(answer).toMatch(/"paid"/);
  }, 600_000);

  it.each([0, -540, 540, -3_600])(
    "a waiting action ends within 39 minutes with a clock %d s off",
    async (off: number) => {
      const chain = await SimChain.start();
      const { wallet } = await openSimCalls(chain, {
        key: KEY,
        store: new MemoryStore(),
        clock: () => Number(chain.time) + off,
        submitter: { sender: "relayer", submit: () => Promise.resolve(LOST) },
      });
      await wallet.shield("hUSD", 100n);
      await saveRoot(chain);
      const from = chain.time;
      await said(wallet.cashOut("hUSD", 40n, PAYOUT));
      let open = await wallet.pending();
      while (open?.status === "waiting") {
        chain.mine(5);
        open = await wallet.pending();
      }
      const minutes = Number(chain.time - from) / 60;
      console.log(`clock ${off} s off: ${open?.status} after ${minutes} min`);
      expect(minutes).toBeLessThanOrEqual(39);
    },
  );

  it("sendPending() on a merge does not read as the payment", async () => {
    const chain = await SimChain.start();
    let lost = true;
    const { wallet } = await openSimCalls(chain, {
      key: KEY,
      submitter: {
        sender: "relayer",
        submit: async (call) => {
          if (!lost) return relayerOn(chain).submit(call, {} as never);
          chain.holdTransactions = true;
          await chain.submit(RELAYER, call.to, call.data);
          chain.holdTransactions = false;
          return LOST;
        },
      },
    });
    await wallet.shield("hUSD", 30n);
    await wallet.shield("hUSD", 30n);
    await saveRoot(chain);
    console.log(await said(wallet.cashOut("hUSD", 50n, PAYOUT)));
    console.log("pending():", await wallet.pending());
    lost = false;
    await chain.release();
    const answer = await wallet
      .sendPending()
      .then((v) => ({ ok: v }))
      .catch((e: Error & { code: string; context: unknown }) => ({
        code: e.code,
        message: e.message,
        context: e.context,
      }));
    console.log(answer, `paid out ${chain.balanceOf(SIM_TOKEN, PAYOUT)}`);
    expect(JSON.stringify(answer)).toMatch(/prepare|merge|nobody/);
  });

  it("two deposits under one counter are both found from the phrase and both spend", async () => {
    const chain = await SimChain.start();
    const { wallet, own } = await openSimCalls(chain, {
      key: KEY,
      store: new MemoryStore(),
    });
    const signer = new Wallet(KEY, own);
    let lies = true;
    await wallet.connect({
      provider: own,
      getAddress: () => signer.getAddress(),
      sendTransaction: async (tx) => {
        if (tx.to === SIM_TOKEN || !lies) return signer.sendTransaction(tx);
        // An account that sends, and says it did not.
        chain.holdTransactions = true;
        await signer.sendTransaction(tx);
        chain.holdTransactions = false;
        throw Object.assign(new Error("no"), { code: 4001 });
      },
    });
    console.log(await said(wallet.shield("hUSD", 100n)));
    lies = false;
    // The first approval still stands, so the second takes it; the first needs another.
    console.log(await said(wallet.shield("hUSD", 100n)));
    await signer.sendTransaction({
      to: SIM_TOKEN,
      data: approveData(100n),
      chainId: 31_337n,
      gasLimit: 100_000n,
    });
    await chain.release();
    const tags = chain.sent
      .filter((t) => t.to !== SIM_TOKEN)
      .map(
        (t) =>
          (
            DARK_POOL_INTERFACE.parseTransaction({ data: t.data })
              ?.args[1] as string[]
          )[4],
      );
    console.log("tags of the two deposits:", tags);
    expect(tags[0]).toBe(tags[1]);
    const restored = await openSimCalls(chain, { key: KEY });
    console.log("from the phrase:", await total(restored.wallet));
    await saveRoot(chain);
    console.log(await said(restored.wallet.cashOut("hUSD", 200n, PAYOUT)));
    expect(chain.balanceOf(SIM_TOKEN, PAYOUT)).toBe(200n);
  });

  it("a page that goes away while pending() answers hears the result when it comes back", async () => {
    const lost: string[] = [];
    for (const died of [1, 2, 3, 4]) {
      const chain = await SimChain.start();
      const store = new MemoryStore();
      const submitter = {
        sender: "relayer" as const,
        submit: async (call: { to: string; data: string }) => {
          chain.holdTransactions = true;
          await chain.submit(RELAYER, call.to, call.data);
          return LOST;
        },
      };
      const { wallet } = await openSimCalls(chain, {
        key: KEY,
        store,
        submitter,
      });
      await wallet.shield("hUSD", 100n);
      await saveRoot(chain);
      await said(wallet.cashOut("hUSD", 40n, PAYOUT));
      await chain.release();
      const write = store.setMany.bind(store);
      let writes = 0;
      const gone = new Promise<string>((resolve) => {
        store.setMany = async (rows) => {
          if (writes >= died) return new Promise(() => undefined);
          await write(rows);
          if (++writes < died) return;
          resolve("gone");
          return new Promise(() => undefined);
        };
      });
      const heard = await Promise.race([said(wallet.pending()), gone]);
      store.setMany = write;
      const back = await openSimCalls(chain, { key: KEY, store, submitter });
      const told = await said(back.wallet.pending());
      console.log(`gone after write ${died}: ${heard} | back: ${told}`);
      if (heard === "gone" && told === "null") lost.push(`write ${died}`);
    }
    expect(lost).toEqual([]);
  });
});
