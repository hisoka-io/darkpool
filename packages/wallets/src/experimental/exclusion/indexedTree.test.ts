import { describe, it, expect } from "vitest";
import { keccak256, toUtf8Bytes } from "ethers";
import { Fr } from "@aztec/foundation/fields";
import {
  EXCL_LEAF_DOMAIN,
  ExclusionTreeError,
  IndexedExclusionTree,
  exclusionLeafHash,
  verifyNotExcluded,
  zeroHashes,
} from "./indexedTree.js";

const hex = (v: bigint): string => "0x" + v.toString(16).padStart(64, "0");
const P = Fr.MODULUS;

// Pinned in packages/circuits-experimental/compliance/compliance_lib/src/exclusion.nr (kat module).
async function katTree(): Promise<IndexedExclusionTree> {
  const t = await IndexedExclusionTree.create(20);
  await t.insert(10n, 100n);
  await t.insert(5n, 50n);
  await t.insert(20n, 0n);
  return t;
}

describe("indexed exclusion tree (experimental)", () => {
  it("leaf domain is keccak256(label) % BN254_Fr", () => {
    expect(EXCL_LEAF_DOMAIN).toBe(
      BigInt(keccak256(toUtf8Bytes("hisoka.excl.leaf.v1"))) % P,
    );
  });

  it("KAT: zero chain, leaves and roots match the Noir vectors", async () => {
    const z = await zeroHashes(21);
    expect(hex(z[1])).toBe(
      "0x0432d99b5879115356b80eb5c2a8bfc2d418948bfa9e5a5e38c44efc7370595c",
    );
    expect(hex(z[20])).toBe(
      "0x03cabc061772b7554a942717041dd27df9676dfa16817a107c4c5e425651178e",
    );
    const empty = await IndexedExclusionTree.create(20);
    expect(hex(empty.root())).toBe(
      "0x100d0c2cc1379920fb3eeb79dec9b4d8b169b1694f737d67da935879fe7406ba",
    );
    expect(hex(await exclusionLeafHash(10n, 20n, 100n))).toBe(
      "0x19a59332f35cc3c5a9862dde9418bba202e9ae23db45dcce96e2a14117fc1d91",
    );
    const t = await katTree();
    expect(hex(t.root())).toBe(
      "0x18366c852ae5261fa656b4b68804a2910e3dbfef25dc5c21f07428b292a061d8",
    );
    const w7 = t.witness(7n);
    expect([w7.value, w7.nextValue, w7.flagEpoch, w7.index]).toEqual([
      5n,
      10n,
      50n,
      2n,
    ]);
    expect(hex(w7.siblings[0])).toBe(
      "0x09894d5f287b8fdec8220e48c9c03a2450d97581d0a43464ce419b2eef2e70e6",
    );
    expect(hex(w7.siblings[1])).toBe(
      "0x2c6e50a9a9efe3d3bea9fd9603a59942a195392c53b59db6ba3e7fd13707cb31",
    );
    expect(w7.siblings[2]).toBe(z[2]);
    const w10 = t.witness(10n);
    expect([w10.value, w10.flagEpoch, w10.index]).toEqual([10n, 100n, 1n]);
    expect(hex(w10.siblings[1])).toBe(
      "0x1a684530c457dfff917627dd496361cc8adfb0312ab380dddd2ae538dbd2604b",
    );
  });

  it("passes absent values for gaps, the top end and values near the modulus", async () => {
    const t = await katTree();
    for (const x of [1n, 7n, 15n, 25n, P - 1n]) {
      expect(await verifyNotExcluded(x, 1000n, t.root(), t.witness(x))).toBe(
        true,
      );
    }
  });

  it("a flag binds only a note still unripe at the flag's epoch", async () => {
    const t = await katTree();
    const w = t.witness(10n);
    expect(await verifyNotExcluded(10n, 99n, t.root(), w)).toBe(true);
    expect(await verifyNotExcluded(10n, 100n, t.root(), w)).toBe(false);
    expect(await verifyNotExcluded(10n, 150n, t.root(), w)).toBe(false);
    expect(
      await verifyNotExcluded(10n, 150n, t.root(), { ...w, flagEpoch: 1000n }),
    ).toBe(false);
  });

  it("an entry stamped epoch 0 binds every note (plain non-membership)", async () => {
    const t = await katTree();
    expect(await verifyNotExcluded(20n, 0n, t.root(), t.witness(20n))).toBe(
      false,
    );
  });

  it("rejects a bracket reused for a listed or out-of-range value", async () => {
    const t = await katTree();
    const w7 = t.witness(7n);
    expect(await verifyNotExcluded(10n, 1000n, t.root(), w7)).toBe(false);
    expect(await verifyNotExcluded(5n, 1000n, t.root(), w7)).toBe(false);
    expect(await verifyNotExcluded(15n, 1000n, t.root(), w7)).toBe(false);
    expect(await verifyNotExcluded(0n, 0n, t.root(), t.witness(1n))).toBe(
      false,
    );
  });

  it("a proof against an old root goes stale once the value is listed", async () => {
    const t = await katTree();
    const before = t.witness(7n);
    const oldRoot = t.root();
    await t.insert(7n, 300n);
    expect(await verifyNotExcluded(7n, 299n, oldRoot, before)).toBe(true);
    expect(await verifyNotExcluded(7n, 299n, t.root(), before)).toBe(false);
    const after = t.witness(7n);
    expect(await verifyNotExcluded(7n, 299n, t.root(), after)).toBe(true);
    expect(await verifyNotExcluded(7n, 300n, t.root(), after)).toBe(false);
  });

  it("insertion order moves leaf positions and the root, never the bracket", async () => {
    const a = await IndexedExclusionTree.create(8);
    const b = await IndexedExclusionTree.create(8);
    for (const v of [3n, 9n, 1n, 40n]) await a.insert(v, 0n);
    for (const v of [40n, 1n, 3n, 9n]) await b.insert(v, 0n);
    expect(a.size).toBe(b.size);
    expect(a.root()).not.toBe(b.root());
    const wa = a.witness(5n);
    const wb = b.witness(5n);
    expect(await verifyNotExcluded(5n, 0n, a.root(), wa)).toBe(true);
    expect(await verifyNotExcluded(5n, 0n, b.root(), wb)).toBe(true);
    expect([wa.value, wa.nextValue]).toEqual([wb.value, wb.nextValue]);
  });

  it("fails closed on bad depth, duplicates, zero, bad epochs and a full tree", async () => {
    await expect(IndexedExclusionTree.create(0)).rejects.toThrow(/depth/);
    await expect(IndexedExclusionTree.create(33)).rejects.toThrow(/depth/);
    const t = await IndexedExclusionTree.create(2);
    await expect(t.insert(0n, 0n)).rejects.toThrow(/\[1, BN254_Fr\)/);
    await expect(t.insert(4n, 1n << 64n)).rejects.toThrow(/u64/);
    expect(() => t.witness(0n)).toThrow(ExclusionTreeError);
    await t.insert(4n, 0n);
    await expect(t.insert(4n, 0n)).rejects.toThrow(/already listed/);
    await t.insert(2n, 0n);
    await t.insert(8n, 0n);
    await expect(t.insert(9n, 0n)).rejects.toThrow(/full/);
  });
});
