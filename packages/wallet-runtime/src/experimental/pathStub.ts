import { Fr } from "@aztec/foundation/fields";
import {
  LEAF_BLOCK_LOG2,
  LEAF_BLOCK_SIZE,
  LeanIMT,
  Poseidon,
  TREE_DEPTH,
} from "@hisoka/wallets";

/**
 * Merkle path stub: the 10 siblings below a note's 1,024-leaf block root, fixed once the block is full. Stored
 * with the note, it lets a spend fold its path from the stub plus the level-10 nodes a wallet already syncs, so
 * the spend makes no positional block read.
 */

export const STUB_LEVELS = LEAF_BLOCK_LOG2;
export const FIELD_BYTES = 32;
export const STUB_BYTES = STUB_LEVELS * FIELD_BYTES;

export class PathStubError extends Error {
  constructor(
    readonly code: "BLOCK_NOT_FULL" | "OFFSET_OUT_OF_BLOCK" | "BLOCK_UNKNOWN",
    message: string,
  ) {
    super(`${code}: ${message}`);
    this.name = "PathStubError";
  }
}

async function blockTree(leaves: readonly Fr[]): Promise<LeanIMT> {
  const tree = new LeanIMT(STUB_LEVELS);
  for (const l of leaves) await tree.insert(l);
  return tree;
}

/**
 * Siblings at levels 0..9 of the leaf at `offset` inside a FULL block. A block's subtree uses the same level
 * constants as the pool tree (blocks align to 2^10), so a depth-10 tree of the block's leaves reproduces them.
 */
export async function pathStub(
  blockLeaves: readonly Fr[],
  offset: number,
): Promise<Fr[]> {
  if (blockLeaves.length !== LEAF_BLOCK_SIZE) {
    throw new PathStubError(
      "BLOCK_NOT_FULL",
      `a stub is fixed only once its block holds ${LEAF_BLOCK_SIZE} leaves; this one holds ${blockLeaves.length}`,
    );
  }
  if (
    !Number.isSafeInteger(offset) ||
    offset < 0 ||
    offset >= LEAF_BLOCK_SIZE
  ) {
    throw new PathStubError(
      "OFFSET_OUT_OF_BLOCK",
      `offset ${offset} is outside [0, ${LEAF_BLOCK_SIZE})`,
    );
  }
  return (await blockTree(blockLeaves)).getMerklePath(offset);
}

/** The level-10 node of a block: its subtree root, under the pool tree's lean rule. */
export async function blockNode(blockLeaves: readonly Fr[]): Promise<Fr> {
  return (await blockTree(blockLeaves)).getRoot();
}

async function leanParent(left: Fr, right: Fr, level: number): Promise<Fr> {
  if (right.isZero()) return left;
  if (left.isZero()) return right;
  return Poseidon.hash([left, right, new Fr(BigInt(level))]);
}

/**
 * Siblings at levels 10..31 of block `blockIndex`, from the level-10 node of every block in the tree (full
 * blocks, then the newest partial one). This is the data a synced Raven client holds without a block read.
 */
export async function upperSiblings(
  blockNodes: readonly Fr[],
  blockIndex: number,
): Promise<Fr[]> {
  if (
    !Number.isSafeInteger(blockIndex) ||
    blockIndex < 0 ||
    blockIndex >= blockNodes.length
  ) {
    throw new PathStubError(
      "BLOCK_UNKNOWN",
      `block ${blockIndex} is outside the ${blockNodes.length} synced level-10 nodes`,
    );
  }
  const zero = new Fr(0n);
  const siblings: Fr[] = [];
  let nodes: readonly Fr[] = blockNodes;
  let index = blockIndex;
  for (let level = STUB_LEVELS; level < TREE_DEPTH; level++) {
    siblings.push(nodes[index ^ 1] ?? zero);
    const next: Fr[] = [];
    for (let i = 0; i < nodes.length; i += 2) {
      next.push(
        await leanParent(nodes[i] ?? zero, nodes[i + 1] ?? zero, level),
      );
    }
    nodes = next;
    index >>= 1;
  }
  return siblings;
}

function fieldHex(f: Fr): string {
  return `0x${f
    .toBigInt()
    .toString(16)
    .padStart(FIELD_BYTES * 2, "0")}`;
}

/** The stub as PSS's JSON payload would carry it today: one 0x-hex string per sibling. */
export function stubJsonHex(stub: readonly Fr[]): string[] {
  return stub.map(fieldHex);
}

/** The stub as 320 raw bytes, base64-encoded for a JSON field. */
export function stubBase64(stub: readonly Fr[]): string {
  const bytes = new Uint8Array(stub.length * FIELD_BYTES);
  stub.forEach((f, i) => bytes.set(f.toBuffer(), i * FIELD_BYTES));
  return Buffer.from(bytes).toString("base64");
}
