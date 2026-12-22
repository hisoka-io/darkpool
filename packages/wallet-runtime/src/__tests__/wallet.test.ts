import { Wallet } from "ethers";
import { describe, expect, it } from "vitest";
import {
  calls,
  counted,
  PAYOUT,
  relayerOn,
  shielded,
  total,
} from "./fixtures/simCalls.js";
import {
  SIM_QUEUE,
  SIM_QUEUE_DELAY,
  SIM_TOKEN,
  SimChain,
} from "./fixtures/simPool.js";
import { openSimCalls, OTHER_PHRASE, PURSE } from "./fixtures/simWallet.js";

describe("the calls by amount", () => {
  it("shields 100 and 50, then cashes out 120: it merges the two notes first and says so", async () => {
    const { chain, wallet, told } = await shielded([100n, 50n]);
    const [held] = (await wallet.balance()).tokens;
    expect(held).toMatchObject({
      symbol: "hUSD",
      total: 150n,
      inOneTransaction: 100n,
    });
    told.length = 0;
    const out = await wallet.cashOut("hUSD", 120n, PAYOUT);
    expect(out).toMatchObject({ status: "paid", transactions: 4 });
    expect(chain.balanceOf(SIM_TOKEN, PAYOUT)).toBe(120n);
    expect(await total(wallet)).toBe(30n);
    expect(told).toContainEqual({ step: "preparing", why: "merging" });
    expect(calls(chain).slice(-4)).toEqual([
      "checkpoint",
      "join",
      "checkpoint",
      "withdraw",
    ]);
  });

  it("a cash out above the fast limit is queued and says when it is released", async () => {
    const { chain, wallet } = await shielded([500n], {
      instant: 0n,
      daily: 0n,
    });
    chain.time += 86_400n;
    await expect(wallet.cashOut("hUSD", 1n, PAYOUT)).rejects.toMatchObject({
      code: "ABOVE_LIMIT",
      context: { limit: "daily" },
    });
    const slow = await shielded([500n], { instant: 100n, daily: 10_000n });
    slow.chain.time += 86_400n;
    const fast = await slow.wallet.cashOut("hUSD", 60n, PAYOUT);
    expect(fast.status).toBe("paid");
    const out = await slow.wallet.cashOut("hUSD", 200n, PAYOUT);
    if (out.status !== "queued") throw new Error("it was paid at once");
    expect(BigInt(out.until.getTime()) / 1000n).toBe(
      slow.chain.time + SIM_QUEUE_DELAY,
    );
    expect(out.payout).toMatchObject({ recipient: PAYOUT, value: 200n });
    expect(slow.chain.balanceOf(SIM_TOKEN, PAYOUT)).toBe(60n);
    expect(await total(slow.wallet)).toBe(240n);
  });

  it("a node that shows the block late never reads as a cash out paid at once", async () => {
    const chain = await SimChain.start({ instant: 0n, daily: 10_000n });
    const { wallet, reads } = await openSimCalls(chain, {
      submitter: relayerOn(chain),
    });
    await wallet.shield("hUSD", 500n);
    chain.time += 86_400n;
    let empty = 0;
    reads.fault = {
      rewrite: (method, answer) => {
        const rows = answer as { address: string }[];
        if (
          method === "eth_getLogs" &&
          rows.some((r) => r.address === SIM_QUEUE) &&
          empty++ < 2
        )
          return rows.filter((r) => r.address !== SIM_QUEUE);
        return undefined;
      },
    };
    const out = await wallet.cashOut("hUSD", 200n, PAYOUT);
    expect(out.status).not.toBe("paid");
    expect(empty).toBeGreaterThan(0);
    reads.fault = {};
    expect(await wallet.cashOut("hUSD", 100n, PAYOUT)).toMatchObject({
      status: "queued",
    });
  });

  it("a wallet opened from its phrase splits its old note by itself before it pays, and says so", async () => {
    const { chain } = await shielded([100n]);
    const payee = await openSimCalls(chain, { phrase: OTHER_PHRASE });
    const to = await payee.wallet.newAddress();
    const again = await openSimCalls(chain);
    expect(await total(again.wallet)).toBe(100n);
    const paid = await again.wallet.pay("hUSD", 30n, to);
    expect(paid.transactions).toBe(4);
    expect(calls(chain).slice(-4)).toEqual([
      "checkpoint",
      "split",
      "checkpoint",
      "privateTransfer",
    ]);
    expect(again.told).toContainEqual({ step: "preparing", why: "restored" });
    expect(await total(payee.wallet)).toBe(30n);
    expect(await total(again.wallet)).toBe(70n);
    again.told.length = 0;
    expect((await again.wallet.pay("hUSD", 30n, to)).transactions).toBe(1);
    expect(again.told.map((t) => t.step)).not.toContain("preparing");
  });

  it("gathers payments that came to different addresses, then cashes them out together", async () => {
    const { chain, wallet } = await shielded([100n]);
    const payee = await openSimCalls(chain, { phrase: OTHER_PHRASE });
    for (const amount of [30n, 25n])
      await wallet.pay("hUSD", amount, await payee.wallet.newAddress());
    expect(await total(payee.wallet)).toBe(55n);
    const out = await payee.wallet.cashOut("hUSD", 50n, PAYOUT);
    expect(out).toMatchObject({ status: "paid" });
    expect(
      calls(chain)
        .filter((c) => c !== "checkpoint")
        .slice(-4),
    ).toEqual(["privateTransfer", "privateTransfer", "join", "withdraw"]);
    expect(payee.told).toContainEqual({ step: "preparing", why: "gathering" });
    expect(await total(payee.wallet)).toBe(5n);
    const old = await openSimCalls(chain);
    await old.wallet.cashOut("hUSD", 45n, PAYOUT);
    expect(await total(old.wallet)).toBe(0n);
  });

  it("names a token by symbol or address, and refuses what is no amount, token or address, sending nothing", async () => {
    const { chain, wallet } = await shielded([100n]);
    const sent = chain.sent.length;
    const elsewhere = await openSimCalls(chain, {
      phrase: OTHER_PHRASE,
      config: {
        chainId: 31_337n,
        pool: Wallet.createRandom().address,
        keystore: Wallet.createRandom().address,
        startBlock: 10,
      },
    });
    const foreign = await elsewhere.wallet.client.ownAddress();
    const { encodeAddress } = await import("@hisoka/wallets/keys");
    const own = await wallet.newAddress();
    for (const refused of [
      () => wallet.pay("hUSD", 0n, own),
      () => wallet.pay("hUSD", -1n, own),
      () => wallet.pay("hBTC", 1n, own),
      () => wallet.pay("hUSD", 1n, `${own.slice(0, -1)}q`),
      () => wallet.pay("hUSD", 1n, PAYOUT),
      async () => wallet.pay("hUSD", 1n, await encodeAddress(foreign.address)),
      () => wallet.cashOut("hUSD", 1n, own),
      () => wallet.cashOut("hUSD", 1n, `0x${"00".repeat(20)}`),
    ])
      await expect(refused()).rejects.toMatchObject({ code: "BAD_INPUT" });
    expect(chain.sent).toHaveLength(sent);
    await wallet.pay(SIM_TOKEN.toLowerCase(), 1n, own);
  });
});

describe("limits, read before anything is proved", () => {
  it("refuses an amount above a cap or above what the account and the wallet hold, with no proof and nothing sent", async () => {
    const { prover, proofs } = counted();
    const chain = await SimChain.start({ depositCap: 1_000n, daily: 0n });
    const { wallet } = await openSimCalls(chain, { prover });
    await wallet.shield("hUSD", 1_000n);
    chain.time += 86_400n;
    const [before, sent] = [proofs(), chain.sent.length];
    await expect(wallet.shield("hUSD", 1_001n)).rejects.toMatchObject({
      code: "ABOVE_LIMIT",
      context: { limit: "deposit", max: "1000" },
    });
    await expect(wallet.shield("hUSD", PURSE)).rejects.toMatchObject({
      code: "INSUFFICIENT_FUNDS",
    });
    await expect(wallet.cashOut("hUSD", 500n, PAYOUT)).rejects.toMatchObject({
      code: "ABOVE_LIMIT",
      context: { limit: "daily", max: "0" },
    });
    await expect(
      wallet.pay("hUSD", 1_001n, await wallet.newAddress()),
    ).rejects.toMatchObject({ code: "INSUFFICIENT_FUNDS" });
    expect([proofs(), chain.sent.length]).toEqual([before, sent]);
  });
});
