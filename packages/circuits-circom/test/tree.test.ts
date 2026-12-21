// SPDX-License-Identifier: Apache-2.0
import fs from "node:fs";
import path from "node:path";
import { beforeAll, describe, expect, it } from "vitest";
import budgets from "./budgets/tree.json";
import {
  accepts,
  forge,
  PKG,
  plantedFaults,
  R,
  type Tester,
  tester,
  toBits,
} from "./harness";

type LevelCase = {
  name: string;
  level: number;
  cur: string;
  sib: string;
  bit: number;
  node: string;
  out: string;
};
type LeanCase = {
  name: string;
  leaf: string;
  index: number;
  path: string[];
  root: string;
};
type SparseCase = {
  name: string;
  leaf: string;
  slot: number;
  path: string[];
  root: string;
};

// Written by scripts/gen_tree_vectors.py from the reference model's fold.
const VECTORS = JSON.parse(
  fs.readFileSync(path.join(PKG, "test", "vectors", "tree.json"), "utf8"),
) as {
  empty_keystore_root: string;
  level: LevelCase[];
  lean: LeanCase[];
  sparse: SparseCase[];
};

const D = 32;
const KS_D = 20;
const TWO_32 = 1n << 32n;
const zeros = (n: number): bigint[] => Array.from({ length: n }, () => 0n);
const big = (xs: string[]): bigint[] => xs.map(BigInt);
const caseNamed = (name: string): LeanCase => {
  const c = VECTORS.lean.find((v) => v.name === name);
  if (!c) throw new Error(`no lean vector named ${name}`);
  return c;
};

describe("LeanLevel", () => {
  let level: Tester;
  beforeAll(async () => {
    level = await tester("level", {
      file: "lib/tree",
      template: "LeanLevel",
      params: [5],
    });
  });

  it("matches the model for both children, an empty sibling and edge values", async () => {
    for (const v of VECTORS.level) {
      expect(v.level).toBe(5);
      await level.expectPass(
        { cur: BigInt(v.cur), sib: BigInt(v.sib), bit: v.bit },
        { out: BigInt(v.out) },
      );
    }
  });

  it("refuses a right child at an empty level", async () => {
    await level.expectFail({ cur: 7n, sib: 0n, bit: 1n });
    await level.expectFail({ cur: 0n, sib: 0n, bit: 1n });
  });

  it("refuses a bit of 2 and of r - 1", async () => {
    await level.expectFail({ cur: 7n, sib: 9n, bit: 2n });
    await level.expectFail({ cur: 7n, sib: 9n, bit: R - 1n });
    // Equal children leave every other wire unchanged, so the boolean constraint alone refuses these.
    await forge(level, { cur: 9n, sib: 9n, bit: 0n }, { "main.bit": 2n });
    await forge(level, { cur: 9n, sib: 9n, bit: 0n }, { "main.bit": -1 });
  });

  it("refuses a forged inverse at a present sibling, with or without a consistent skip and out", async () => {
    const input = { cur: 7n, sib: 9n, bit: 0n };
    await forge(level, input, { "main.inv": 0n });
    await forge(level, input, { "main.inv": 1n });
    await forge(level, input, {
      "main.inv": 0n,
      "main.skip": 1n,
      "main.out": 7n,
    });
  });

  it("gives one skip and one out for every inverse at an empty sibling", async () => {
    const input = { cur: 7n, sib: 0n, bit: 0n };
    for (const inv of [1n, 12345n, R - 1n])
      expect(await accepts(level, input, { "main.inv": inv })).toBe(true);
    await forge(level, input, {
      "main.skip": 0n,
      "main.out": BigInt(VECTORS.level[3].node),
    });
  });
});

describe("LeanRoot", () => {
  let lean: Tester;
  beforeAll(async () => {
    lean = await tester("lean", {
      file: "lib/tree",
      template: "LeanRoot",
      params: [D],
    });
  });

  it("matches the model on every vector", async () => {
    for (const v of VECTORS.lean) {
      await lean.expectPass(
        { leaf: BigInt(v.leaf), index: BigInt(v.index), path: big(v.path) },
        { root: BigInt(v.root) },
      );
    }
  });

  it("returns the leaf on an all-zero path at index 0 and refuses any other index there", async () => {
    const leaf = 1234567n;
    await lean.expectPass({ leaf, index: 0n, path: zeros(D) }, { root: leaf });
    for (const index of [1n, 5n, 1n << 31n, TWO_32 - 1n])
      await lean.expectFail({ leaf, index, path: zeros(D) });
  });

  it("refuses a bit at an empty level below a filled one", async () => {
    const v = caseNamed(
      "leaf 4 of a 5-leaf tree: empty levels 0 and 1 below level 2",
    );
    for (const index of [5n, 6n, 7n])
      await lean.expectFail({ leaf: BigInt(v.leaf), index, path: big(v.path) });
  });

  it("gives another root when two siblings are swapped and when a sibling moves to another level", async () => {
    const full = caseNamed("full path, random index");
    const swapped = caseNamed("full path with siblings 3 and 7 swapped");
    expect(swapped.index).toBe(full.index);
    expect(swapped.root).not.toBe(full.root);
    const moved = VECTORS.lean.filter((v) =>
      v.name.startsWith("one sibling at level"),
    );
    expect(moved).toHaveLength(2 * D);
    expect(new Set(moved.map((v) => v.root)).size).toBe(2 * D);
  });

  it("refuses an index of 2^32 or more and a second index for one leaf", async () => {
    const v = caseNamed("full path, random index");
    const leaf = BigInt(v.leaf);
    const at = big(v.path);
    const index = BigInt(v.index);
    for (const bad of [TWO_32, index + TWO_32, R - 1n, R - TWO_32 + index])
      await lean.expectFail({ leaf, index: bad, path: at });
    await lean.expectFail({ leaf, index: TWO_32, path: zeros(D) });
    // With leaf 0 and an empty path every other wire is 0 for any bits, so only the index constraints refuse these.
    const empty = { leaf: 0n, index: 0n, path: zeros(D) };
    await forge(lean, empty, { "main.index": TWO_32 });
    await forge(lean, empty, { "main.index": 1n });
    await forge(lean, empty, { "main.bit[0]": 1n });
    await forge(lean, empty, { "main.bit[0]": 1n, "main.index": 1n });
  });

  it("refuses non-binary bits that sum to the index", async () => {
    // At level 0 the sibling equals the leaf, so bit 0 changes no other wire.
    const leaf = 99n;
    const at = [leaf, ...zeros(D - 1)];
    await lean.expectPass({ leaf, index: 0n, path: at });
    await forge(
      lean,
      { leaf, index: 0n, path: at },
      { "main.bit[0]": 2n, "main.index": 2n },
    );
    await forge(
      lean,
      { leaf, index: 0n, path: at },
      { "main.bit[0]": -1, "main.index": -1 },
    );
  });
});

describe("SparseRoot", () => {
  let sparse: Tester;
  let one: Tester;
  beforeAll(async () => {
    sparse = await tester("sparse", {
      file: "lib/tree",
      template: "SparseRoot",
      params: [KS_D],
    });
    one = await tester("one", {
      file: "lib/tree",
      template: "SparseRoot",
      params: [1],
    });
  });

  it("matches the model at slots 0, 777 and 2^20 - 1 and on the empty tree", async () => {
    expect(VECTORS.sparse.map((v) => v.slot)).toEqual([
      0,
      777,
      (1 << KS_D) - 1,
      777,
      777,
      0,
    ]);
    for (const v of VECTORS.sparse) {
      await sparse.expectPass(
        {
          leaf: BigInt(v.leaf),
          bit: toBits(BigInt(v.slot), KS_D),
          path: big(v.path),
        },
        { root: BigInt(v.root) },
      );
    }
    expect(VECTORS.sparse[5].root).toBe(VECTORS.empty_keystore_root);
  });

  it("gives another root for another slot and hashes a zero sibling", async () => {
    const v = VECTORS.sparse[1];
    const input = {
      leaf: BigInt(v.leaf),
      bit: toBits(776n, KS_D),
      path: big(v.path),
    };
    await sparse.expectPass(input);
    const other = await sparse.compute(input, ["root"]);
    expect(other.root).not.toBe(BigInt(v.root));
    expect(VECTORS.sparse[3].leaf).toBe("0x0");
    expect(VECTORS.sparse[3].root).not.toBe("0x0");
  });

  it("leaves the boolean check of its bits to the caller, as its contract says", async () => {
    const bit = [2n];
    const witness = await one.calculateWitness({ leaf: 5n, bit, path: [5n] });
    await one.expectConstraintPass(witness);
  });
});

describe("constraint budgets at O2", () => {
  for (const b of budgets.templates) {
    it(`${b.template}(${b.params.join(", ")}) is ${b.nonlinear} + ${b.linear}`, async () => {
      const t = await tester("count", {
        file: "lib/tree",
        template: b.template,
        params: b.params.map(BigInt),
        opt: 2,
      });
      expect(await t.getConstraintCount()).toBe(b.nonlinear + b.linear);
    });
  }
});

plantedFaults("tree");
