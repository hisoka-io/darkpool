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

/** The pool's note tree rebuilt from its history: the genesis leaf, then every output leaf in leaf-index order. Every
 *  leaf but the last is laid in level by level, so each inner node is hashed once; inserting the last one computes the
 *  root over them as the pool did. */
export async function noteTreeFromHistory(
  history: PoolHistory,
): Promise<LeanIMT> {
  const tree = await newSeededTree(history.chainId);
  const leaves = [...tree.levels[0]];
  for (const action of history.actions)
    for (const row of action.outputs) {
      if (BigInt(leaves.length) !== row.leafIndex)
        throw new PoolHistoryError(
          `output leaf index ${row.leafIndex} arrives when the tree holds ${leaves.length} leaves`,
        );
      if (row.leaf === 0n) throw new Error("leaf must be non-zero");
      leaves.push(new Fr(row.leaf));
    }
  const last = leaves.pop();
  if (last === undefined || leaves.length === 0) return tree;
  tree.nextLeafIndex = leaves.length;
  let nodes = leaves;
  for (let level = 0; level < tree.depth; level++) {
    tree.levels[level] = nodes;
    nodes = await parentsOf(nodes, level);
  }
  await tree.insert(last);
  return tree;
}

/** The level above `nodes`: a node with no right sibling passes up unhashed. */
async function parentsOf(nodes: readonly Fr[], level: number): Promise<Fr[]> {
  const height = new Fr(BigInt(level));
  const parents: Fr[] = [];
  for (let i = 0; i < nodes.length; i += 2)
    parents.push(
      i + 1 < nodes.length
        ? await Poseidon.hash([nodes[i], nodes[i + 1], height])
        : nodes[i],
    );
  return parents;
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
