import { describe, expect, it } from "vitest";
import { AttemptsLostError, addressTag } from "@hisoka/wallets/keys";
import { DARK_POOL_INTERFACE } from "../abi.js";
import { HowlClient } from "../client/index.js";
import { MemoryStore } from "../store/memoryStore.js";
import { SIM_TOKEN, SimChain, SimNode } from "./fixtures/simPool.js";
import {
  approveData,
  openSimWallet,
  OTHER_PHRASE,
  type SimWallet,
} from "./fixtures/simWallet.js";

const deposits = (chain: SimChain): number =>
  chain.sent.filter(
    (t) =>
      DARK_POOL_INTERFACE.parseTransaction({ data: t.data })?.name ===
      "deposit",
  ).length;
const values = async (w: SimWallet): Promise<bigint[]> =>
  HowlClient.unspent(await w.client.sync())
    .map((n) => n.note.value)
    .sort((a, b) => Number(a - b));

describe("what a wallet remembers across a reload", () => {
  it("gives every payer an address of its own, before any of them pays and after a reload", async () => {
    const chain = await SimChain.start();
    const store = new MemoryStore();
    const before = await openSimWallet(chain, { store });
    const tags = [
      addressTag((await before.client.newAddress()).address),
      addressTag((await before.client.newAddress()).address),
    ];
    const after = await openSimWallet(chain, { store });
    tags.push(addressTag((await after.client.newAddress()).address));
    expect(new Set(tags).size).toBe(3);
    const own = addressTag((await after.client.ownAddress()).address);
    expect(tags).not.toContain(own);
  });

  it("stops at the most unpaid addresses a restore can find, and goes on once one is paid", async () => {
    const chain = await SimChain.start();
    const payee = await openSimWallet(chain, { phrase: OTHER_PHRASE });
    const given = [];
    for (;;)
      try {
        given.push(await payee.client.newAddress());
      } catch (err) {
        expect(err).toMatchObject({ code: "ADDRESS_LIMIT" });
        break;
      }
    // Indexes 1 to 19: index 0 is the wallet's own and counts towards the restore's window of 20.
    expect(given.length).toBe(19);
    const payer = await openSimWallet(chain);
    await payer.client.deposit(SIM_TOKEN, 100n);
    const [note] = HowlClient.unspent(await payer.client.sync());
    await payer.client.transfer(note.leafIndex, given[4].address, 30n, [
      0n,
      0n,
    ]);
    await payee.client.newAddress();
    expect(await values(payee)).toEqual([30n]);
  });

  it("pays from a note shielded before the reload with no split; without the store it asks for one", async () => {
    const chain = await SimChain.start();
    const store = new MemoryStore();
    const first = await openSimWallet(chain, { store });
    await first.client.sync();
    await first.client.deposit(SIM_TOKEN, 100n);
    const to = (
      await (
        await openSimWallet(chain, { phrase: OTHER_PHRASE })
      ).client.newAddress()
    ).address;
    const [note] = HowlClient.unspent(await first.client.sync());
    const restored = await openSimWallet(chain);
    await expect(
      restored.client.transfer(note.leafIndex, to, 30n, [0n, 0n]),
    ).rejects.toBeInstanceOf(AttemptsLostError);
    const reloaded = await openSimWallet(chain, { store });
    await reloaded.client.transfer(note.leafIndex, to, 30n, [0n, 0n]);
    expect(await values(reloaded)).toEqual([70n]);
  });

  it("two shields fired together send one deposit", async () => {
    const chain = await SimChain.start();
    const { client } = await openSimWallet(chain);
    const results = await Promise.allSettled([
      client.deposit(SIM_TOKEN, 100n),
      client.deposit(SIM_TOKEN, 100n),
    ]);
    expect(results.map((r) => r.status)).toEqual(["fulfilled", "rejected"]);
    expect((results[1] as PromiseRejectedResult).reason).toMatchObject({
      code: "ACTION_OPEN",
    });
    expect(deposits(chain)).toBe(1);
  });

  it("a shield whose receipt times out blocks the next, also after a reload, until its note shows", async () => {
    const chain = await SimChain.start();
    const store = new MemoryStore();
    const key = `0x${"11".repeat(32)}`;
    const wallet = await openSimWallet(chain, { store, key });
    await wallet.client.deposit(SIM_TOKEN, 10n);
    // Approved ahead, so the deposit is the one transaction that waits.
    await chain.submit(wallet.account, SIM_TOKEN, approveData(1_000n));
    chain.holdTransactions = true;
    const late = await wallet.client.deposit(SIM_TOKEN, 100n).catch((e) => e);
    expect(late).toMatchObject({ code: "UNCONFIRMED" });
    expect(late.context.txHash).toMatch(/^0x[0-9a-f]{64}$/);
    const reloaded = await openSimWallet(chain, { store, key });
    await expect(
      reloaded.client.deposit(SIM_TOKEN, 100n),
    ).rejects.toMatchObject({
      code: "ACTION_OPEN",
      context: { txHash: late.context.txHash },
    });
    expect(deposits(chain)).toBe(2);
    await chain.release();
    chain.holdTransactions = false;
    // It landed, and the user has to hear that before another one goes out.
    await expect(reloaded.client.deposit(SIM_TOKEN, 5n)).rejects.toMatchObject({
      code: "EARLIER_LANDED",
    });
    await reloaded.client.told();
    await reloaded.client.deposit(SIM_TOKEN, 5n);
    expect(await values(reloaded)).toEqual([5n, 10n, 100n]);
  });

  it("a shield whose tab died before it learned the hash still blocks the next", async () => {
    const chain = await SimChain.start();
    const store = new MemoryStore();
    const key = `0x${"22".repeat(32)}`;
    const wallet = await openSimWallet(chain, { store, key });
    await chain.submit(wallet.account, SIM_TOKEN, approveData(1_000n));
    chain.holdTransactions = true;
    wallet.own.fault = {
      rewrite: (method) => {
        if (method === "eth_sendRawTransaction")
          throw new Error("the connection closed");
        return undefined;
      },
    };
    await expect(wallet.client.deposit(SIM_TOKEN, 100n)).rejects.toMatchObject({
      code: "UNCONFIRMED",
    });
    const reloaded = await openSimWallet(chain, { store, key });
    expect(await reloaded.client.pending()).toMatchObject({
      action: "deposit",
      txHash: null,
    });
    await expect(
      reloaded.client.deposit(SIM_TOKEN, 100n),
    ).rejects.toMatchObject({ code: "ACTION_OPEN" });
    await chain.release();
    expect(await reloaded.client.pending()).toBeNull();
    expect(await values(reloaded)).toEqual([100n]);
  });

  it("a shield nobody lands stops blocking when the pool would refuse it for its age", async () => {
    const chain = await SimChain.start();
    const wallet = await openSimWallet(chain);
    await chain.submit(wallet.account, SIM_TOKEN, approveData(1_000n));
    chain.holdTransactions = true;
    await expect(wallet.client.deposit(SIM_TOKEN, 100n)).rejects.toMatchObject({
      code: "UNCONFIRMED",
    });
    chain.time += 2_200n;
    chain.mine();
    chain.holdTransactions = false;
    await wallet.client.deposit(SIM_TOKEN, 60n);
    await chain.release();
    expect(await values(wallet)).toEqual([60n]);
  });

  it("keeps one deposit lane across reloads and never repeats a counter", async () => {
    const chain = await SimChain.start();
    const store = new MemoryStore();
    for (let i = 0; i < 3; i++) {
      const { client } = await openSimWallet(chain, { store });
      // What a page asks first; the last result may be told once more.
      await client.pending();
      await client.deposit(SIM_TOKEN, 10n);
    }
    const { restored } = await (await openSimWallet(chain)).client.sync();
    expect(restored.depositLanes).toEqual([{ lane: 0n, highestCounter: 2n }]);
  });

  it("shows no private value of a run in what it stored", async () => {
    const chain = await SimChain.start();
    const store = new MemoryStore();
    const wallet = await openSimWallet(chain, { store });
    const payee = (
      await (
        await openSimWallet(chain, { phrase: OTHER_PHRASE })
      ).client.newAddress()
    ).address;
    await wallet.client.sync();
    await wallet.client.newAddress();
    await wallet.client.deposit(SIM_TOKEN, 100n);
    const [note] = HowlClient.unspent(await wallet.client.sync());
    const paid = await wallet.client.transfer(note.leafIndex, payee, 30n, [
      0xfeedn,
      7n,
    ]);
    const kept = [...store.rows].filter(([k]) => !k.includes(".logs."));
    expect(kept.length).toBeGreaterThan(4);
    const dump = JSON.stringify(kept);
    for (const secret of [
      paid.nullifiers[0],
      payee.viewX,
      payee.nkX,
      note.leaf,
    ])
      for (const text of [secret.toString(), secret.toString(16)])
        expect(dump).not.toContain(text);
  });

  it("a reload never reads a node that trails the last transaction of this wallet", async () => {
    const chain = await SimChain.start();
    const store = new MemoryStore();
    const wallet = await openSimWallet(chain, { store });
    await wallet.client.deposit(SIM_TOKEN, 100n);
    const late = new SimNode(chain);
    let heads = 0;
    late.fault = {
      rewrite: (method, head) =>
        method === "eth_blockNumber" && heads++ < 3
          ? `0x${(Number(head) - 1).toString(16)}`
          : undefined,
    };
    const again = await openSimWallet(chain, { store, provider: late });
    expect(await values(again)).toEqual([100n]);
    expect(heads).toBeGreaterThan(3);
  });
});
