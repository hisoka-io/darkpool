import { getBytes } from "ethers";
import { AdaptorError } from "../errors.js";
import { DARK_POOL_INTERFACE } from "./abi.js";

/**
 * The pool's checkpoint trigger, as `DarkPool.CHECKPOINT_EVERY` and `DarkPool.CHECKPOINT_MAX_AGE` set it: an action
 * that leaves this many leaves pending, or any leaf pending this long after the last checkpoint, saves a root
 * before it returns.
 */
export const CHECKPOINT_EVERY = 16n;
export const CHECKPOINT_MAX_AGE_SECONDS = 600n;

/**
 * Checkpoint gas at a leaf count with one set bit, and per further set bit: the fold hashes once at every set bit
 * above the lowest. Fitted over public `checkpoint()` execution (gasUsed minus the 21,000 intrinsic) at popcounts 1,
 * 2, 5, 10, 11, 16, 20, 21 and 32 so that the model is at or above every measurement (47,623 at one bit, 766,544 at
 * 32); that bounds the same fold run at the end of an action. Re-measure when `MerkleTreeLib` changes.
 */
export const CHECKPOINT_BASE_GAS = 51_000n;
export const CHECKPOINT_GAS_PER_SET_BIT = 23_300n;

const TREE_CAPACITY = 1n << 32n;

/**
 * Absolute gas to add to an estimate made at `leafCount` leaves, so the action still fits when a checkpoint falls due
 * before it lands. A percentage margin scales with the verifier, not the tree, so it cannot cover this. The bound is
 * the dearest checkpoint at any count below the next power of two above `leafCount` (every bit of that range set),
 * because other actions can land first and move the count the checkpoint runs at.
 */
export function checkpointGasHeadroom(leafCount: bigint): bigint {
  if (leafCount < 1n || leafCount >= TREE_CAPACITY) {
    throw new AdaptorError(
      `leaf count ${leafCount} is outside the pool tree (1..${TREE_CAPACITY - 1n}); read getNextLeafIndex() again`,
    );
  }
  const bits = BigInt(leafCount.toString(2).length);
  return CHECKPOINT_BASE_GAS + CHECKPOINT_GAS_PER_SET_BIT * (bits - 1n);
}

/** Leaves one paid execution can insert before its own action runs: a Kage settlement's six and the fee's change. */
const PAID_EXECUTION_LEAVES = 7n;
const CHECKPOINT_ACTION_MARGIN_BPS = 2_000n;
/** The sandbox's call into the pool and the pool's reentrancy lock, outside the fold the model covers. */
const CHECKPOINT_ACTION_OVERHEAD_GAS = 12_000n;

/**
 * The pool's `checkpoint()` as the action of a paid execution whose payment already ran the user's pool action:
 * anyone may call it, it saves the leaves the payment inserted and does nothing when none wait, so the exit's fee is
 * never spent on a failed action. `leafCount` is the pool's leaf count when the quote is requested.
 */
export function howlCheckpointAction(
  pool: string,
  leafCount: bigint,
): { target: string; data: Uint8Array; gasLimit: bigint } {
  const fold =
    checkpointGasHeadroom(leafCount + PAID_EXECUTION_LEAVES) +
    CHECKPOINT_ACTION_OVERHEAD_GAS;
  return {
    target: pool,
    data: getBytes(DARK_POOL_INTERFACE.encodeFunctionData("checkpoint")),
    gasLimit: (fold * (10_000n + CHECKPOINT_ACTION_MARGIN_BPS)) / 10_000n,
  };
}
