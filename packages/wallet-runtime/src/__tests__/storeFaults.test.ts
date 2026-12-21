import { describe, expect, it } from "vitest";
import { SealedStore } from "../store/sealedStore.js";
import { MemoryStore } from "./fixtures/memoryStore.js";

const KEY = new Uint8Array(32).fill(7);

describe("sealed store under load", () => {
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
  });

  it("gives back the exact text it was given", async () => {
    const store = await SealedStore.open(new MemoryStore(), "p", KEY);
    for (const text of ["\ufeffmemo", "\ud800"]) {
      await store.set("k", text);
      expect(await store.get("k")).toBe(text);
    }
  });

  it("refuses a row copied from another deployment's prefix", async () => {
    const inner = new MemoryStore();
    const a = await SealedStore.open(inner, "pool-a.w", KEY);
    const b = await SealedStore.open(inner, "pool-b.w", KEY);
    await a.set("k", "one");
    const [name] = [...inner.rows.keys()];
    inner.rows.set(
      name.replace("pool-a", "pool-b"),
      inner.rows.get(name) ?? "",
    );
    await expect(b.get("k")).rejects.toMatchObject({
      code: "STORE_UNREADABLE",
    });
  });

  it("does not tell a short value from a long one", async () => {
    const inner = new MemoryStore();
    const store = await SealedStore.open(inner, "p", KEY);
    await store.set("a", "1");
    await store.set("b", "a memo of some length");
    const [a, b] = [...inner.rows.values()].map((v) => v.length);
    expect(a).toBe(b);
  });
});
