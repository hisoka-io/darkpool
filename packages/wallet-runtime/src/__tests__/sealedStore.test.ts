import { describe, expect, it } from "vitest";
import { WalletRuntimeError } from "../errors.js";
import { SealedStore, walletIdOf } from "../store/sealedStore.js";
import { MemoryStore } from "../store/memoryStore.js";

const KEY = new Uint8Array(32).fill(7);
const OTHER = new Uint8Array(32).fill(8);

describe("sealed store", () => {
  it("gives back what it kept, deletes on null, and shows neither names nor values", async () => {
    const inner = new MemoryStore();
    const store = await SealedStore.open(inner, "pool.wallet", KEY);
    await store.setMany([
      ["try:0xnullifier:0xpayee", "memo words"],
      ["addresses", "3"],
    ]);
    const again = await SealedStore.open(inner, "pool.wallet", KEY);
    expect(await again.get("try:0xnullifier:0xpayee")).toBe("memo words");
    expect(await again.get("never written")).toBeNull();
    const dump = JSON.stringify([...inner.rows]);
    for (const secret of ["nullifier", "payee", "memo", "addresses"])
      expect(dump).not.toContain(secret);
    expect(
      [...inner.rows.keys()].every((k) => k.startsWith("pool.wallet.")),
    ).toBe(true);
    await again.setMany([["addresses", null]]);
    expect(await again.get("addresses")).toBeNull();
    expect(inner.rows.size).toBe(1);
  });

  it("refuses a changed row, a row moved under another name and another wallet's key", async () => {
    const inner = new MemoryStore();
    const store = await SealedStore.open(inner, "p", KEY);
    await store.set("a", "one");
    await store.set("b", "two");
    const [a, b] = [...inner.rows.keys()];
    const [rowA, rowB] = [inner.rows.get(a) ?? "", inner.rows.get(b) ?? ""];
    inner.rows.set(a, rowB);
    await expect(store.get("a")).rejects.toMatchObject({
      code: "STORE_UNREADABLE",
    } satisfies Partial<WalletRuntimeError>);
    inner.rows.set(
      a,
      `${rowA.slice(0, -2)}${rowA.endsWith("00") ? "01" : "00"}`,
    );
    await expect(store.get("a")).rejects.toBeInstanceOf(WalletRuntimeError);
    const stranger = await SealedStore.open(inner, "p", OTHER);
    expect(await stranger.get("b")).toBeNull();
    expect(await walletIdOf(KEY)).not.toBe(await walletIdOf(OTHER));
  });

  it("keeps the later of two writes to one row when the first batch is larger", async () => {
    const store = await SealedStore.open(new MemoryStore(), "p", KEY);
    await Promise.all([
      store.setMany([
        ["history", "x".repeat(2_000_000)],
        ["counter", "1"],
      ]),
      store.setMany([["counter", "2"]]),
    ]);
    expect(await store.get("counter")).toBe("2");
    await store.set("text", "\ufeffmemo");
    expect(await store.get("text")).toBe("\ufeffmemo");
  });
});
