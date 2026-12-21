import { Wallet } from "ethers";
import { describe, expect, it } from "vitest";
import { MemoryStore } from "../store/memoryStore.js";
import {
  calls,
  counted,
  PAYOUT,
  relayerOn,
  saveRoot,
  shielded,
  total,
} from "./fixtures/simCalls.js";
import {
  SIM_TOKEN,
  SimChain,
  type SimOptions,
  simProver,
} from "./fixtures/simPool.js";
import { openSimCalls, OTHER_PHRASE } from "./fixtures/simWallet.js";

describe("the public account", () => {
  it("on chain 1 is refused by every call, with no proof and nothing sent", async () => {
    const { prover, proofs } = counted();
    const { chain, wallet, own } = await shielded([100n], {}, { prover });
    const to = await wallet.newAddress();
    await saveRoot(chain);
    const [before, sent] = [proofs(), chain.sent.length];
    own.fault = {
      rewrite: (method) => (method === "eth_chainId" ? "0x1" : undefined),
    };
    for (const call of [
      () => wallet.shield("hUSD", 1n),
      () => wallet.pay("hUSD", 1n, to),
      () => wallet.cashOut("hUSD", 1n, PAYOUT),
    ])
      await expect(call()).rejects.toMatchObject({ code: "WRONG_NETWORK" });
    expect([proofs(), chain.sent.length]).toEqual([before, sent]);
  });

  it("is only needed to shield when a relayer sends the rest, and can connect later", async () => {
    const { chain, wallet } = await shielded([100n]);
    const payee = await openSimCalls(chain, {
      phrase: OTHER_PHRASE,
      submitter: relayerOn(chain),
      noAccount: true,
    });
    expect(payee.wallet.account).toBeNull();
    await wallet.pay("hUSD", 40n, await payee.wallet.newAddress());
    await expect(payee.wallet.shield("hUSD", 1n)).rejects.toMatchObject({
      code: "NO_ACCOUNT",
    });
    await payee.wallet.cashOut("hUSD", 10n, PAYOUT);
    expect(chain.balanceOf(SIM_TOKEN, PAYOUT)).toBe(10n);
    const alone = await openSimCalls(chain, { noAccount: true });
    await expect(
      alone.wallet.cashOut("hUSD", 10n, PAYOUT),
    ).rejects.toMatchObject({ code: "NO_ACCOUNT" });
    const signer = new Wallet(Wallet.createRandom().privateKey, payee.own);
    chain.mint(SIM_TOKEN, signer.address, 5n);
    await payee.wallet.connect(signer);
    expect(payee.wallet.account).toBe(signer.address);
    await payee.wallet.shield("hUSD", 5n);
    expect(await total(payee.wallet)).toBe(35n);
  });

  it("says so when its owner declines, and the wallet is free at once", async () => {
    const { chain, wallet, own } = await shielded([100n]);
    const signer = new Wallet(Wallet.createRandom().privateKey, own);
    signer.sendTransaction = () =>
      Promise.reject(Object.assign(new Error("no"), { code: 4001 }));
    chain.mint(SIM_TOKEN, signer.address, 50n);
    await wallet.connect(signer);
    await saveRoot(chain);
    const sent = chain.sent.length;
    await expect(wallet.shield("hUSD", 50n)).rejects.toMatchObject({
      code: "DECLINED",
    });
    await expect(wallet.cashOut("hUSD", 50n, PAYOUT)).rejects.toMatchObject({
      code: "DECLINED",
    });
    expect(chain.sent).toHaveLength(sent);
    expect(await wallet.pending()).toBeNull();
  });
});

describe("a result the wallet did not see", () => {
  const lateCashOut = async (value: bigint, pool: SimOptions = {}) => {
    const store = new MemoryStore();
    const world = await shielded([100n], pool, { store });
    world.chain.time += 86_400n;
    await world.wallet.pay("hUSD", 1n, await world.wallet.newAddress());
    await saveRoot(world.chain);
    world.chain.holdTransactions = true;
    await expect(
      world.wallet.cashOut("hUSD", value, PAYOUT),
    ).rejects.toMatchObject({ code: "UNCONFIRMED" });
    return { ...world, store };
  };

  it("is waiting, then landed with its payout, told once", async () => {
    const { chain, store } = await lateCashOut(40n, {
      instant: 0n,
      daily: 10_000n,
    });
    const again = await openSimCalls(chain, { store });
    expect(await again.wallet.pending()).toMatchObject({
      call: "cashOut",
      status: "waiting",
    });
    await chain.release();
    chain.mine(50);
    expect(await again.wallet.pending()).toMatchObject({
      call: "cashOut",
      status: "landed",
      txHash: expect.stringMatching(/^0x[0-9a-f]{64}$/) as string,
      payout: { recipient: PAYOUT, value: 40n },
    });
    expect(await again.wallet.pending()).toBeNull();
  });

  it("holds back the same call once when it landed in the meantime, and lets another one through", async () => {
    const { chain, wallet } = await lateCashOut(40n);
    await expect(wallet.cashOut("hUSD", 40n, PAYOUT)).rejects.toMatchObject({
      code: "ACTION_OPEN",
    });
    chain.holdTransactions = false;
    await chain.release();
    await expect(wallet.cashOut("hUSD", 40n, PAYOUT)).rejects.toMatchObject({
      code: "EARLIER_LANDED",
    });
    expect(chain.balanceOf(SIM_TOKEN, PAYOUT)).toBe(40n);
    await wallet.cashOut("hUSD", 40n, PAYOUT);
    expect(chain.balanceOf(SIM_TOKEN, PAYOUT)).toBe(80n);

    const other = await lateCashOut(40n);
    other.chain.holdTransactions = false;
    await other.chain.release();
    await other.wallet.pay("hUSD", 5n, await other.wallet.newAddress());
  });

  it("expired is told once, and the call goes through again", async () => {
    const { chain, wallet } = await lateCashOut(40n);
    chain.pending.length = 0;
    chain.holdTransactions = false;
    chain.time += 1_900n;
    expect(await wallet.pending()).toMatchObject({
      call: "cashOut",
      status: "expired",
    });
    expect(await wallet.pending()).toBeNull();
    await wallet.cashOut("hUSD", 40n, PAYOUT);
    expect(chain.balanceOf(SIM_TOKEN, PAYOUT)).toBe(40n);
  });

  it("a merge cut short is a preparing step, never the payment itself", async () => {
    const world: { chain?: SimChain } = {};
    const { chain, wallet } = await shielded(
      [60n, 50n],
      {},
      {
        prover: {
          ...simProver,
          join: (w) => {
            if (world.chain !== undefined) world.chain.holdTransactions = true;
            return simProver.join(w);
          },
        },
      },
    );
    world.chain = chain;
    const to = await wallet.newAddress();
    await expect(wallet.pay("hUSD", 100n, to)).rejects.toMatchObject({
      code: "UNCONFIRMED",
    });
    chain.holdTransactions = false;
    await chain.release();
    expect(await wallet.pending()).toMatchObject({
      call: "prepare",
      status: "landed",
    });
    await wallet.pay("hUSD", 100n, to);
    expect(calls(chain).filter((c) => c === "join")).toHaveLength(1);
  });
});
