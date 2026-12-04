// Off-chain copy of the keystore tree, rebuilt from the contract's (slot, leaf) events. MUST fold exactly like Noir
// circuits/shared/src/keystore.nr sparse_root: empty leaf 0, node = Poseidon2([left, right, level]) (untagged).

import { poseidon2Hash } from "@aztec/foundation/crypto";
import { Fr } from "@aztec/foundation/fields";
import { EMPTY_ROOT, KS_DEPTH } from "./constants.js";
import { KeystoreInputError } from "./errors.js";
import { assertField, assertSlot } from "./leaf.js";

async function poseidon2(words: bigint[]): Promise<bigint> {
  return (await poseidon2Hash(words.map((w) => new Fr(w)))).toBigInt();
}

export interface KeystoreLeafEvent {
  readonly slot: bigint;
  readonly leaf: bigint;
  /** The root the contract emitted after writing this leaf. */
  readonly newRoot: bigint;
}

export class KeystoreTree {
  // levels[0] holds leaves; levels[d] holds the nodes d levels up. Absent entries are the empty subtree.
  private readonly levels: Map<bigint, bigint>[];

  private constructor(private readonly zeros: readonly bigint[]) {
    this.levels = Array.from({ length: KS_DEPTH + 1 }, () => new Map());
  }

  static async create(): Promise<KeystoreTree> {
    const zeros: bigint[] = [0n];
    for (let i = 0; i < KS_DEPTH; i++) {
      zeros.push(await poseidon2([zeros[i], zeros[i], BigInt(i)]));
    }
    if (zeros[KS_DEPTH] !== EMPTY_ROOT)
      throw new KeystoreInputError(
        "EMPTY_ROOT",
        `computed empty root ${zeros[KS_DEPTH]} differs from the pinned constant`,
      );
    return new KeystoreTree(zeros);
  }

  /** Replays events in chain order; a later event for a slot replaces its leaf, as the contract does. Each event's
   *  emitted root and the contract's `currentRoot` are checked, so a dropped, reordered or missing trailing event
   *  fails here, before any proof is built on a stale path. */
  static async fromEvents(
    events: readonly KeystoreLeafEvent[],
    currentRoot: bigint,
  ): Promise<KeystoreTree> {
    const tree = await KeystoreTree.create();
    for (const [i, e] of events.entries()) {
      const root = await tree.set(e.slot, e.leaf);
      if (root !== e.newRoot)
        throw new KeystoreInputError(
          "events",
          `event ${i} (slot ${e.slot}) emitted root ${e.newRoot}, replay gives ${root}: the event list is incomplete or out of order`,
        );
    }
    if (tree.root() !== currentRoot)
      throw new KeystoreInputError(
        "events",
        `replay of ${events.length} events gives root ${tree.root()}, the contract's current root is ${currentRoot}: events are missing`,
      );
    return tree;
  }

  private node(level: number, index: bigint): bigint {
    return this.levels[level].get(index) ?? this.zeros[level];
  }

  root(): bigint {
    return this.node(KS_DEPTH, 0n);
  }

  leaf(slot: bigint): bigint {
    assertSlot(slot);
    return this.node(0, slot);
  }

  /** Siblings from the leaf up, the `path` witness of every keystore circuit. */
  path(slot: bigint): bigint[] {
    assertSlot(slot);
    const out: bigint[] = [];
    let index = slot;
    for (let level = 0; level < KS_DEPTH; level++) {
      out.push(this.node(level, index ^ 1n));
      index >>= 1n;
    }
    return out;
  }

  async set(slot: bigint, leaf: bigint): Promise<bigint> {
    assertSlot(slot);
    assertField("leaf", leaf);
    this.levels[0].set(slot, leaf);
    let index = slot;
    let current = leaf;
    for (let level = 0; level < KS_DEPTH; level++) {
      const sibling = this.node(level, index ^ 1n);
      current =
        (index & 1n) === 0n
          ? await poseidon2([current, sibling, BigInt(level)])
          : await poseidon2([sibling, current, BigInt(level)]);
      index >>= 1n;
      this.levels[level + 1].set(index, current);
    }
    return current;
  }
}

/** The root a circuit computes for `leaf` at `slot` over `path`; lets a wallet check a path before proving. */
export async function rootFromPath(
  leaf: bigint,
  slot: bigint,
  path: readonly bigint[],
): Promise<bigint> {
  assertSlot(slot);
  if (path.length !== KS_DEPTH)
    throw new KeystoreInputError(
      "path",
      `has ${path.length} siblings, want ${KS_DEPTH}`,
    );
  let current = leaf;
  for (let level = 0; level < KS_DEPTH; level++) {
    const right = ((slot >> BigInt(level)) & 1n) === 1n;
    current = right
      ? await poseidon2([path[level], current, BigInt(level)])
      : await poseidon2([current, path[level], BigInt(level)]);
  }
  return current;
}
