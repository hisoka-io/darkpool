import { describe, it, expect } from "vitest";
import { keccak256, toUtf8Bytes } from "ethers";
import { Fr } from "@aztec/foundation/fields";
import {
  EXCL_LEAF_DOMAIN,
  ExclusionTreeError,
  IndexedExclusionTree,
  verifyNonMembership,
  zeroHashes,
} from "./indexedTree.js";

const hex = (v: bigint): string => "0x" + v.toString(16).padStart(64, "0");
const P = Fr.MODULUS;

// Pinned in packages/circuits-experimental/compliance/compliance_lib/src/exclusion.nr (kat module).
async function katTree(): Promise<IndexedExclusionTree> {
  const t = await IndexedExclusionTree.create(20);
  for (const v of [10n, 5n, 20n]) await t.insert(v);
  return t;
}

describe("indexed exclusion tree (experimental)", () => {
  it("leaf domain is keccak256(label) % BN254_Fr", () => {
    expect(EXCL_LEAF_DOMAIN).toBe(
      BigInt(keccak256(toUtf8Bytes("hisoka.excl.leaf.v1"))) % P,
    );
  });

  it("KAT: zero chain and roots match the Noir vectors", async () => {
    const z = await zeroHashes(21);
    expect(hex(z[1])).toBe(
      "0x0432d99b5879115356b80eb5c2a8bfc2d418948bfa9e5a5e38c44efc7370595c",
    );
    expect(hex(z[20])).toBe(
      "0x03cabc061772b7554a942717041dd27df9676dfa16817a107c4c5e425651178e",
    );
    const empty = await IndexedExclusionTree.create(20);
    expect(hex(empty.root())).toBe(
      "0x1dc91e62541efeed787811b8bc2d220d9a95d7a4aa2e279518b5afc87c7aca94",
    );
    const t = await katTree();
    expect(hex(t.root())).toBe(
      "0x2afde301cfaec647b0d337647f270d650dc79cfbc574b968c2a51131232df8b4",
    );
    const w = await t.proveNonMembership(7n);
    expect([w.lowValue, w.lowNextValue, w.lowIndex]).toEqual([5n, 10n, 2n]);
    expect(hex(w.siblings[0])).toBe(
      "0x2f243a7e458470a6593a1295587613f2144eb270024e57ecdae0716d10f28472",
    );
    expect(w.siblings[2]).toBe(z[2]);
  });

  it("proves non-membership for gaps, the top end and values near the modulus", async () => {
    const t = await katTree();
    for (const x of [1n, 7n, 15n, 25n, P - 1n]) {
      expect(
        await verifyNonMembership(x, t.root(), await t.proveNonMembership(x)),
      ).toBe(true);
    }
  });

  it("refuses to prove a listed value and rejects a reused bracket", async () => {
    const t = await katTree();
    await expect(t.proveNonMembership(10n)).rejects.toThrow(ExclusionTreeError);
    const w7 = await t.proveNonMembership(7n);
    expect(await verifyNonMembership(10n, t.root(), w7)).toBe(false);
    expect(await verifyNonMembership(5n, t.root(), w7)).toBe(false);
  });

  it("a proof against an old root goes stale once the value is listed", async () => {
    const t = await katTree();
    const before = await t.proveNonMembership(7n);
    const oldRoot = t.root();
    await t.insert(7n);
    expect(await verifyNonMembership(7n, oldRoot, before)).toBe(true);
    expect(await verifyNonMembership(7n, t.root(), before)).toBe(false);
    await expect(t.proveNonMembership(7n)).rejects.toThrow(/listed/);
  });

  it("insertion order moves leaf positions and the root, never the bracket", async () => {
    const a = await IndexedExclusionTree.create(8);
    const b = await IndexedExclusionTree.create(8);
    for (const v of [3n, 9n, 1n, 40n]) await a.insert(v);
    for (const v of [40n, 1n, 3n, 9n]) await b.insert(v);
    expect(a.size).toBe(b.size);
    expect(a.root()).not.toBe(b.root());
    const wa = await a.proveNonMembership(5n);
    const wb = await b.proveNonMembership(5n);
    expect(await verifyNonMembership(5n, a.root(), wa)).toBe(true);
    expect(await verifyNonMembership(5n, b.root(), wb)).toBe(true);
    expect([wa.lowValue, wa.lowNextValue]).toEqual([
      wb.lowValue,
      wb.lowNextValue,
    ]);
  });

  it("fails closed on bad depth, duplicates, zero and a full tree", async () => {
    await expect(IndexedExclusionTree.create(0)).rejects.toThrow(/depth/);
    await expect(IndexedExclusionTree.create(33)).rejects.toThrow(/depth/);
    const t = await IndexedExclusionTree.create(2);
    await expect(t.insert(0n)).rejects.toThrow(/\[1, BN254_Fr\)/);
    await t.insert(4n);
    await expect(t.insert(4n)).rejects.toThrow(/already listed/);
    await t.insert(2n);
    await t.insert(8n);
    await expect(t.insert(9n)).rejects.toThrow(/full/);
  });
});
