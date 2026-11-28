import { Fr } from "@aztec/foundation/fields";
import { Poseidon } from "../crypto/Poseidon.js";

export class LeanIMT {
  private readonly zeroValue: Fr = new Fr(0n);
  public levels: Fr[][];
  public nextLeafIndex: number = 0;
  private currentRoot: Fr = new Fr(0n);

  constructor(public readonly depth: number) {
    if (depth < 1 || depth > 32) {
      throw new Error("Invalid depth");
    }
    this.levels = Array.from({ length: depth }, () => []);
  }

  public async insert(leaf: Fr): Promise<Fr> {
    if (leaf.equals(this.zeroValue)) {
      throw new Error("leaf must be non-zero");
    }
    const leafIndex = this.nextLeafIndex;
    const capacity = BigInt(2) ** BigInt(this.depth);
    if (BigInt(leafIndex) >= capacity) {
      throw new Error("Tree is full");
    }

    this.levels[0].push(leaf);
    this.nextLeafIndex++;

    let currentComputedNode = leaf;
    let currentIndexInLevel = leafIndex;

    for (let level = 0; level < this.depth; ++level) {
      const siblingIndex =
        currentIndexInLevel % 2 === 0
          ? currentIndexInLevel + 1
          : currentIndexInLevel - 1;
      const siblingNode =
        siblingIndex < this.levels[level].length
          ? this.levels[level][siblingIndex]
          : this.zeroValue;

      const left =
        (currentIndexInLevel & 1) === 0 ? currentComputedNode : siblingNode;
      const right =
        (currentIndexInLevel & 1) === 0 ? siblingNode : currentComputedNode;

      if (left.equals(this.zeroValue) && right.equals(this.zeroValue)) {
        currentComputedNode = this.zeroValue;
      } else if (right.equals(this.zeroValue)) {
        currentComputedNode = left;
      } else if (left.equals(this.zeroValue)) {
        currentComputedNode = right;
      } else {
        currentComputedNode = await Poseidon.hash([
          left,
          right,
          new Fr(BigInt(level)),
        ]);
      }

      const parentIndex = Math.floor(currentIndexInLevel / 2);

      if (level < this.depth - 1) {
        if (parentIndex >= this.levels[level + 1].length) {
          this.levels[level + 1].push(currentComputedNode);
        } else {
          this.levels[level + 1][parentIndex] = currentComputedNode;
        }
      }
      currentIndexInLevel = parentIndex;
    }

    this.currentRoot = currentComputedNode;
    return currentComputedNode;
  }

  public getRoot(): Fr {
    return this.currentRoot;
  }

  /**
   * Root of the tree that held only the first `count` leaves: the root a checkpoint at that count saved.
   */
  public async getRootAt(count: number): Promise<Fr> {
    this.assertCount(count);
    return this.nodeAt(this.depth, 0, count, new Map());
  }

  /**
   * Path for `index` in the tree that held only the first `count` leaves. A pool saves roots only at
   * checkpoints, so a spend proves at a checkpointed count, which can sit below the synced leaf count.
   */
  public async getMerklePathAt(index: number, count: number): Promise<Fr[]> {
    this.assertCount(count);
    if (!Number.isSafeInteger(index) || index < 0 || index >= count) {
      throw new Error(
        `leaf index ${index} is not below the leaf count ${count} the path is built at`,
      );
    }
    const partial = new Map<number, Fr>();
    const path: Fr[] = [];
    let current = index;
    for (let level = 0; level < this.depth; level++) {
      path.push(await this.nodeAt(level, current ^ 1, count, partial));
      current = Math.floor(current / 2);
    }
    return path;
  }

  private assertCount(count: number): void {
    if (
      !Number.isSafeInteger(count) ||
      count < 0 ||
      count > this.nextLeafIndex
    ) {
      throw new Error(
        `leaf count ${count} is outside the synced tree (0..${this.nextLeafIndex} leaves)`,
      );
    }
  }

  /**
   * Node `position` at `level` over the first `count` leaves. A complete subtree never changes once full, so
   * its stored value holds at any later count; only the one subtree per level that straddles `count` is
   * recomputed (memoised in `partial`, keyed by level).
   */
  private async nodeAt(
    level: number,
    position: number,
    count: number,
    partial: Map<number, Fr>,
  ): Promise<Fr> {
    const span = 2 ** level;
    const start = position * span;
    if (start >= count) return this.zeroValue;
    if (start + span <= count) {
      if (level === this.depth) return this.currentRoot;
      const stored = this.levels[level]?.[position];
      if (stored === undefined) {
        throw new Error(
          `complete node at level ${level}, position ${position} is missing from the synced tree`,
        );
      }
      return stored;
    }
    const memo = partial.get(level);
    if (memo !== undefined) return memo;
    const left = await this.nodeAt(level - 1, position * 2, count, partial);
    const right = await this.nodeAt(
      level - 1,
      position * 2 + 1,
      count,
      partial,
    );
    let node: Fr;
    if (right.equals(this.zeroValue)) {
      node = left;
    } else if (left.equals(this.zeroValue)) {
      node = right;
    } else {
      node = await Poseidon.hash([left, right, new Fr(BigInt(level - 1))]);
    }
    partial.set(level, node);
    return node;
  }

  public getMerklePath(index: number): Fr[] {
    if (index >= this.nextLeafIndex) {
      throw new Error("Index out of bounds");
    }

    const path: Fr[] = [];
    let currentIndex = index;

    for (let level = 0; level < this.depth; level++) {
      const siblingIndex =
        currentIndex % 2 === 0 ? currentIndex + 1 : currentIndex - 1;

      if (siblingIndex < this.levels[level].length) {
        path.push(this.levels[level][siblingIndex]);
      } else {
        path.push(this.zeroValue);
      }

      currentIndex = Math.floor(currentIndex / 2);
    }

    return path;
  }
}
