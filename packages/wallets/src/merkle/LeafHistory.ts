import { Fr } from "@aztec/foundation/fields";
import { foldPath } from "../tx/witnessSources.js";
import { LeanIMT } from "./LeanIMT.js";
import { TREE_DEPTH } from "./genesis.js";

/**
 * One inserted leaf: `(leafIndex, commitment)` of a `NewNote` or `NewPrivateMemo` log, or the genesis leaf at index 0
 * (`GenesisSeeded.genesisLeaf`).
 */
export interface LeafLog {
  readonly leafIndex: bigint;
  readonly leaf: Fr;
}

/**
 * One saved root: a decoded `CheckpointSaved(bytes32 indexed root, uint256 leafCount)` log. A pool that saved a root
 * on every insert (before checkpoint roots) maps each `LeafInserted(leafIndex, leaf, newRoot)` to
 * `{ root: newRoot, leafCount: leafIndex + 1 }`.
 */
export interface CheckpointLog {
  readonly root: Fr;
  readonly leafCount: bigint;
}

export class LeafHistoryError extends Error {
  constructor(
    readonly reason:
      | "LOG_GAP"
      | "ZERO_LEAF"
      | "TREE_FULL"
      | "ROOT_MISMATCH"
      | "UNKNOWN_ROOT"
      | "SIZE_HINT_MISMATCH"
      | "SIZE_OUT_OF_RANGE"
      | "NOT_A_CHECKPOINT"
      | "INDEX_NOT_BELOW_SIZE",
    message: string,
  ) {
    super(message);
    this.name = "LeafHistoryError";
  }
}

/**
 * The pool's tree at every size a root was saved at, rebuilt from its leaf logs and checked against its checkpoint
 * logs. A Kage solver proves against the taker's root, which is the root of some saved size `n`; the maker's input
 * note must sit below `n` and its path must be the one in the tree of exactly `n` leaves, not the current tree (a
 * right sibling that was empty at `n` may be filled now).
 *
 * Every checkpoint root is recomputed while building, so a gapped, reordered or forged log list is refused
 * instead of producing paths that fail in the prover.
 */
export class LeafHistory {
  private constructor(
    private readonly tree: LeanIMT,
    private readonly rootBySize: ReadonlyMap<number, Fr>,
    private readonly sizeByRoot: ReadonlyMap<bigint, number>,
  ) {}

  /** Build from every leaf log of the pool in index order, starting at the genesis leaf, and its checkpoint logs. */
  static async fromLogs(
    leaves: readonly LeafLog[],
    checkpoints: readonly CheckpointLog[],
    depth: number = TREE_DEPTH,
  ): Promise<LeafHistory> {
    const tree = new LeanIMT(depth);
    const capacity = 1n << BigInt(depth);
    for (let i = 0; i < leaves.length; i++) {
      const log = leaves[i]!;
      if (log.leafIndex !== BigInt(i)) {
        throw new LeafHistoryError(
          "LOG_GAP",
          `leaf log ${i} carries leafIndex ${log.leafIndex}; leaf logs must be contiguous from index 0`,
        );
      }
      if (log.leaf.isZero()) {
        throw new LeafHistoryError(
          "ZERO_LEAF",
          `leaf log ${i} carries a zero leaf; the pool never inserts one`,
        );
      }
      if (BigInt(i) >= capacity) {
        throw new LeafHistoryError(
          "TREE_FULL",
          `leaf log ${i} exceeds the depth-${depth} tree capacity of ${capacity} leaves`,
        );
      }
      await tree.insert(log.leaf);
    }
    const rootBySize = new Map<number, Fr>();
    const sizeByRoot = new Map<bigint, number>();
    for (const cp of checkpoints) {
      if (cp.leafCount < 1n || cp.leafCount > BigInt(leaves.length)) {
        throw new LeafHistoryError(
          "SIZE_OUT_OF_RANGE",
          `checkpoint at ${cp.leafCount} leaves is outside the ${leaves.length} leaf logs given`,
        );
      }
      const size = Number(cp.leafCount);
      const root = await tree.getRootAt(size);
      if (!root.equals(cp.root)) {
        throw new LeafHistoryError(
          "ROOT_MISMATCH",
          `checkpoint at ${size} leaves: recomputed root ${root.toString()} != logged root ${cp.root.toString()}`,
        );
      }
      rootBySize.set(size, root);
      sizeByRoot.set(root.toBigInt(), size);
    }
    return new LeafHistory(tree, rootBySize, sizeByRoot);
  }

  /** Number of leaves seen, i.e. the current size. */
  get size(): number {
    return this.tree.nextLeafIndex;
  }

  /** The tree size `root` was saved at, or undefined if this pool never saved it. */
  sizeAt(root: Fr): number | undefined {
    return this.sizeByRoot.get(root.toBigInt());
  }

  /** The size `root` maps to, refusing an unknown root or a taker's hint that disagrees with the logs. */
  resolveSize(root: Fr, hintedSize: number): number {
    const size = this.sizeAt(root);
    if (size === undefined) {
      throw new LeafHistoryError(
        "UNKNOWN_ROOT",
        `root ${root.toString()} is not a root of this pool's tree (${this.size} leaves indexed)`,
      );
    }
    if (size !== hintedSize) {
      throw new LeafHistoryError(
        "SIZE_HINT_MISMATCH",
        `root ${root.toString()} is the root at size ${size}, but the hint says ${hintedSize}`,
      );
    }
    return size;
  }

  /** The root saved for the tree holding exactly the first `size` leaves. */
  rootAt(size: number): Fr {
    this.assertSize(size);
    const root = this.rootBySize.get(size);
    if (root === undefined) {
      throw new LeafHistoryError(
        "NOT_A_CHECKPOINT",
        `no root was saved at size ${size}; a proof can only use a size the pool checkpointed`,
      );
    }
    return root;
  }

  /**
   * The inclusion path of `leafIndex` in the tree of exactly `size` leaves, verified to fold (with the circuit's
   * level-absorbing hash) to the logged root at that size before it is returned.
   */
  async pathAt(
    leafIndex: number,
    size: number,
  ): Promise<{ siblings: Fr[]; root: Fr }> {
    this.assertSize(size);
    if (!Number.isSafeInteger(leafIndex) || leafIndex < 0) {
      throw new LeafHistoryError(
        "INDEX_NOT_BELOW_SIZE",
        `leaf index ${leafIndex} is not a non-negative integer`,
      );
    }
    if (leafIndex >= size) {
      throw new LeafHistoryError(
        "INDEX_NOT_BELOW_SIZE",
        `leaf index ${leafIndex} is not inside the tree of size ${size}; a note inserted after the root cannot be proven against it`,
      );
    }
    const root = this.rootAt(size);
    const siblings = await this.tree.getMerklePathAt(leafIndex, size);
    const folded = await foldPath(
      this.tree.levels[0]![leafIndex]!,
      leafIndex,
      siblings,
    );
    if (!folded.equals(root)) {
      throw new LeafHistoryError(
        "ROOT_MISMATCH",
        `path for leaf ${leafIndex} at size ${size} folds to ${folded.toString()}, not the logged root ${root.toString()}`,
      );
    }
    return { siblings, root };
  }

  private assertSize(size: number): void {
    if (!Number.isSafeInteger(size) || size < 1 || size > this.size) {
      throw new LeafHistoryError(
        "SIZE_OUT_OF_RANGE",
        `tree size ${size} is outside 1..${this.size} (the sizes this history has seen)`,
      );
    }
  }
}
