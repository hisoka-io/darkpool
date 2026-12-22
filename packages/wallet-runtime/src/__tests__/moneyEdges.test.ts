import { describe, expect, it } from "vitest";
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
import { openSimCalls, OTHER_PHRASE } from "./fixtures/simWallet.js";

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
  });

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
});
