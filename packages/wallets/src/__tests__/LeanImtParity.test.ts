import { describe, it, expect } from "vitest";
import { LeanIMT } from "../merkle/LeanIMT.js";
import { toFr } from "../crypto/fields.js";
import { foldPath } from "../tx/witnessSources.js";

// Parity vs circuit lib.nr kat_leanimt_tri_parity: the 'right-zero-sibling -> parent = left child' lean rule must match both sides.
const DEPTH = 32;

async function treeOf(n: number): Promise<LeanIMT> {
  const t = new LeanIMT(DEPTH);
  for (let i = 1; i <= n; i++) await t.insert(toFr(BigInt(i)));
  return t;
}

const CASES: Array<{ n: number; root: string }> = [
  {
    n: 16,
    root: "0x27785efe80248e9c945c1b2af10d8a8f24d3fedbbaac546e6ce7272206e6cc99",
  },
  {
    n: 17,
    root: "0x09b1b3b74d6b8d08fc8fd03e1d0b1672fe3aecd488d7ed030b91f3fac1456461",
  },
  {
    n: 33,
    root: "0x0e98ae5275a8150809382554f307b2d12a4411de2d2f296f8fecefd091498ca5",
  },
  {
    n: 40,
    root: "0x0c65ee133f15f3e41b526a7c27c8f71545f41a92e096fa35e8552b3937272fa2",
  },
];

describe("LeanIMT Noir<->TS parity (deep indices)", () => {
  for (const { n, root } of CASES) {
    it(`root for n=${n} leaves matches the circuit KAT`, async () => {
      const t = await treeOf(n);
      const tsRoot =
        "0x" + t.getRoot().toBigInt().toString(16).padStart(64, "0");
      expect(tsRoot).toBe(root);
    });
  }

  it("getMerklePath returns a full depth-32 path at a deep index", async () => {
    const t = await treeOf(40);
    expect(t.getMerklePath(39).length).toBe(DEPTH);
  });
});

const hex = (t: { toBigInt(): bigint }) =>
  "0x" + t.toBigInt().toString(16).padStart(64, "0");

describe("LeanIMT at a past leaf count (the root a checkpoint saved)", () => {
  it("a 40-leaf tree reproduces the circuit KAT roots at counts 16, 17 and 33", async () => {
    const t = await treeOf(40);
    for (const { n, root } of CASES) {
      expect(hex(await t.getRootAt(n))).toBe(root);
    }
  });

  it("every count 0..40 equals the root of a tree that only ever held that many leaves", async () => {
    const t = await treeOf(40);
    expect((await t.getRootAt(0)).toBigInt()).toBe(0n);
    for (let c = 1; c <= 40; c++) {
      expect(hex(await t.getRootAt(c)), `count ${c}`).toBe(
        hex((await treeOf(c)).getRoot()),
      );
    }
  });

  it("every path at every past count folds to that count's root", async () => {
    const t = await treeOf(23);
    for (let c = 1; c <= 23; c++) {
      const root = await t.getRootAt(c);
      for (let i = 0; i < c; i++) {
        const path = await t.getMerklePathAt(i, c);
        expect(path.length).toBe(DEPTH);
        expect(
          (await foldPath(toFr(BigInt(i + 1)), i, path)).equals(root),
          `leaf ${i} at count ${c}`,
        ).toBe(true);
      }
    }
  });

  it("at the synced count the path and root equal the current ones", async () => {
    const t = await treeOf(29);
    expect((await t.getRootAt(29)).equals(t.getRoot())).toBe(true);
    for (const i of [0, 7, 16, 28]) {
      const atCount = await t.getMerklePathAt(i, 29);
      const current = t.getMerklePath(i);
      expect(atCount.map(hex)).toStrictEqual(current.map(hex));
    }
  });

  it("refuses a count beyond the synced tree and an index at or above the count", async () => {
    const t = await treeOf(5);
    await expect(t.getRootAt(6)).rejects.toThrow(/outside the synced tree/);
    await expect(t.getRootAt(-1)).rejects.toThrow(/outside the synced tree/);
    await expect(t.getMerklePathAt(3, 3)).rejects.toThrow(
      /not below the leaf count/,
    );
    await expect(t.getMerklePathAt(0, 6)).rejects.toThrow(
      /outside the synced tree/,
    );
  });
});
