import { Fr } from "@aztec/foundation/fields";
import { Poseidon } from "../crypto/Poseidon.js";
import type { LeanIMT } from "../merkle/LeanIMT.js";
import { newSeededTree } from "../merkle/genesis.js";
import { type PoolHistory, PoolHistoryError } from "./history.js";

export class NoteTreeError extends Error {
  constructor(message: string) {
    super(`note tree: ${message}`);
    this.name = "NoteTreeError";
  }
}

/** The pool's note tree rebuilt from its history: the genesis leaf, then every output leaf in leaf-index order. */
export async function noteTreeFromHistory(
  history: PoolHistory,
): Promise<LeanIMT> {
  const tree = await newSeededTree(history.chainId);
  for (const action of history.actions)
    for (const row of action.outputs) {
      if (BigInt(tree.nextLeafIndex) !== row.leafIndex)
        throw new PoolHistoryError(
          `output leaf index ${row.leafIndex} arrives when the tree holds ${tree.nextLeafIndex} leaves`,
        );
      await tree.insert(new Fr(row.leaf));
    }
  return tree;
}

/**
 * The root the spend circuits compute for `leaf` at `index` over `path` (Noir shared `lean_imt_inclusion_proof`): a
 * zero sibling passes the node up unhashed, otherwise the parent is `Poseidon2([left, right, level])`. Refuses what
 * the circuit refuses: an index that puts the leaf on the right of an empty level. Lets a wallet check a path before
 * it proves.
 */
export async function foldPath(
  leaf: Fr,
  index: bigint,
  path: readonly Fr[],
): Promise<Fr> {
  if (index < 0n || index >= 1n << BigInt(path.length))
    throw new NoteTreeError(
      `leaf index ${index} does not fit a path of ${path.length} levels`,
    );
  let current = leaf;
  for (const [level, sibling] of path.entries()) {
    const right = ((index >> BigInt(level)) & 1n) === 1n;
    if (sibling.isZero()) {
      if (right)
        throw new NoteTreeError(
          `leaf index ${index} sits on the right of empty level ${level}; no tree holds it there`,
        );
      continue;
    }
    current = await Poseidon.hash(
      right
        ? [sibling, current, new Fr(BigInt(level))]
        : [current, sibling, new Fr(BigInt(level))],
    );
  }
  return current;
}
