// Experimental: fixed-depth indexed Merkle tree for exclusion (non-membership) proofs, after Aztec's indexed
// nullifier tree: each leaf stores (value, next_value), the leaves form a sorted linked list from a sentinel
// (0, 0), and x is absent iff some leaf brackets it: value < x < next_value (next_value 0 = no successor).
// Leaf = Poseidon2(EXCL_LEAF_DOMAIN, value, next_value); node at height h = Poseidon2(left, right, h); an empty slot
// is 0. Noir twin: packages/circuits-experimental/compliance/compliance_lib/src/exclusion.nr.

import { poseidon2Hash } from "@aztec/foundation/crypto";
import { Fr } from "@aztec/foundation/fields";

// keccak256("hisoka.excl.leaf.v1") % BN254_Fr
export const EXCL_LEAF_DOMAIN =
  0x1bfbf47e6b7c0ef623c5eb210f2e71805a36007a5c6e96461d1459c988d5c034n;

const P = Fr.MODULUS;
const MAX_DEPTH = 32;

export class ExclusionTreeError extends Error {
  constructor(message: string) {
    super(`exclusion-tree: ${message}`);
    this.name = "ExclusionTreeError";
  }
}

export interface IndexedLeaf {
  value: bigint;
  nextValue: bigint;
  nextIndex: number;
}

export interface NonMembershipWitness {
  lowValue: bigint;
  lowNextValue: bigint;
  lowIndex: bigint;
  siblings: bigint[];
}

async function h3(a: bigint, b: bigint, c: bigint): Promise<bigint> {
  return (await poseidon2Hash([new Fr(a), new Fr(b), new Fr(c)])).toBigInt();
}

export async function exclusionLeafHash(
  value: bigint,
  nextValue: bigint,
): Promise<bigint> {
  return h3(EXCL_LEAF_DOMAIN, value, nextValue);
}

export async function zeroHashes(depth: number): Promise<bigint[]> {
  const z: bigint[] = [0n];
  for (let h = 1; h < depth; h++)
    z.push(await h3(z[h - 1], z[h - 1], BigInt(h)));
  return z;
}

export async function rootFromPath(
  leaf: bigint,
  index: bigint,
  siblings: readonly bigint[],
): Promise<bigint> {
  if (index < 0n || index >= 1n << BigInt(siblings.length))
    throw new ExclusionTreeError(
      `index ${index} does not fit depth ${siblings.length}`,
    );
  let cur = leaf;
  for (let i = 0; i < siblings.length; i++) {
    const right = (index >> BigInt(i)) & 1n;
    cur =
      right === 1n
        ? await h3(siblings[i], cur, BigInt(i + 1))
        : await h3(cur, siblings[i], BigInt(i + 1));
  }
  return cur;
}

export async function verifyNonMembership(
  x: bigint,
  root: bigint,
  w: NonMembershipWitness,
): Promise<boolean> {
  if (!(w.lowValue < x)) return false;
  if (w.lowNextValue !== 0n && !(x < w.lowNextValue)) return false;
  const leaf = await exclusionLeafHash(w.lowValue, w.lowNextValue);
  return (await rootFromPath(leaf, w.lowIndex, w.siblings)) === root;
}

export class IndexedExclusionTree {
  private readonly leaves: IndexedLeaf[] = [];
  private readonly nodes: Map<number, bigint>[];

  private constructor(
    readonly depth: number,
    private readonly zeros: bigint[],
  ) {
    this.nodes = Array.from(
      { length: depth + 1 },
      () => new Map<number, bigint>(),
    );
  }

  static async create(depth: number): Promise<IndexedExclusionTree> {
    if (!Number.isInteger(depth) || depth < 1 || depth > MAX_DEPTH)
      throw new ExclusionTreeError(
        `depth must be an integer in [1, ${MAX_DEPTH}]`,
      );
    const zeros = await zeroHashes(depth + 1);
    const tree = new IndexedExclusionTree(depth, zeros);
    tree.leaves.push({ value: 0n, nextValue: 0n, nextIndex: 0 });
    await tree.writeLeaf(0);
    return tree;
  }

  get size(): number {
    return this.leaves.length;
  }

  root(): bigint {
    return this.node(this.depth, 0);
  }

  has(x: bigint): boolean {
    return x !== 0n && this.leaves.some((l) => l.value === x);
  }

  async insert(x: bigint): Promise<void> {
    if (x <= 0n || x >= P)
      throw new ExclusionTreeError("value must lie in [1, BN254_Fr)");
    if (this.has(x))
      throw new ExclusionTreeError(`value ${x} is already listed`);
    if (this.leaves.length >= 2 ** this.depth)
      throw new ExclusionTreeError(`tree of depth ${this.depth} is full`);
    const lowIndex = this.lowIndexFor(x);
    const low = this.leaves[lowIndex];
    const newIndex = this.leaves.length;
    this.leaves.push({
      value: x,
      nextValue: low.nextValue,
      nextIndex: low.nextIndex,
    });
    low.nextValue = x;
    low.nextIndex = newIndex;
    await this.writeLeaf(lowIndex);
    await this.writeLeaf(newIndex);
  }

  async proveNonMembership(x: bigint): Promise<NonMembershipWitness> {
    if (x <= 0n || x >= P)
      throw new ExclusionTreeError("value must lie in [1, BN254_Fr)");
    if (this.has(x))
      throw new ExclusionTreeError(
        `value ${x} is listed; no non-membership proof exists`,
      );
    const lowIndex = this.lowIndexFor(x);
    const low = this.leaves[lowIndex];
    return {
      lowValue: low.value,
      lowNextValue: low.nextValue,
      lowIndex: BigInt(lowIndex),
      siblings: this.siblings(lowIndex),
    };
  }

  private lowIndexFor(x: bigint): number {
    let best = 0;
    for (let i = 0; i < this.leaves.length; i++) {
      const v = this.leaves[i].value;
      if (v < x && v >= this.leaves[best].value) best = i;
    }
    return best;
  }

  private node(level: number, index: number): bigint {
    return this.nodes[level].get(index) ?? this.zeros[level];
  }

  private siblings(index: number): bigint[] {
    const out: bigint[] = [];
    let i = index;
    for (let level = 0; level < this.depth; level++) {
      out.push(this.node(level, i ^ 1));
      i >>= 1;
    }
    return out;
  }

  private async writeLeaf(index: number): Promise<void> {
    const l = this.leaves[index];
    let cur = await exclusionLeafHash(l.value, l.nextValue);
    this.nodes[0].set(index, cur);
    let i = index;
    for (let level = 0; level < this.depth; level++) {
      const sib = this.node(level, i ^ 1);
      cur =
        (i & 1) === 1
          ? await h3(sib, cur, BigInt(level + 1))
          : await h3(cur, sib, BigInt(level + 1));
      i >>= 1;
      this.nodes[level + 1].set(i, cur);
    }
  }
}
