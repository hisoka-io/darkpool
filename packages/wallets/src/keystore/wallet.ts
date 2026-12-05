// Wallet rules for keystore accounts (docs/design/keystore.md section 8). Pure functions of explicit inputs: no
// clock, no chain reads.

import {
  NOW_GRID,
  NOW_TOLERANCE,
  ROTATION_DELAY,
  SWEEP_LEAD,
} from "./constants.js";
import { KeystoreInputError } from "./errors.js";
import { assertU64, type KeystoreLeaf, pendingLive } from "./leaf.js";

/** The last keystore root the wallet synced and the latest block time at which it saw that root current (the synced
 *  block's time, or the time the root was superseded). */
export interface KeystoreSyncPoint {
  readonly root: bigint;
  readonly currentAt: bigint;
}

export interface KeystoreContext {
  readonly ksRoot: bigint;
  readonly now: bigint;
}

export function gridFloor(t: bigint): bigint {
  assertU64("time", t);
  return t - (t % NOW_GRID);
}

export function gridCeil(t: bigint): bigint {
  const floor = gridFloor(t);
  return floor === t ? t : floor + NOW_GRID;
}

/**
 * The `ks_root` and `now` of every spend, by one rule that reads no owner kind, so a key-owned spend and an
 * account-owned spend carry the same kind of context words: the synced root and its `currentAt` rounded down to the
 * hour grid. A grid time is never later than a time the root was current, so `requireSpendable` accepts it while
 * the root is current or recently superseded.
 */
export function keystoreContext(sync: KeystoreSyncPoint): KeystoreContext {
  return { ksRoot: sync.root, now: gridFloor(sync.currentAt) };
}

/**
 * Which key of an account's leaf signs at a grid `now`: a scheduled or recovered key with eta E from the first grid
 * time at or after E, the key it replaces below that. A `now` off the grid near a public eta would link the spend
 * to that slot, so the wallet never leaves the grid to spend earlier.
 */
export function signingKeyAt(
  leaf: KeystoreLeaf,
  now: bigint,
): "stored" | "scheduled" {
  if (now !== gridFloor(now))
    throw new KeystoreInputError(
      "now",
      `${now} is off the ${NOW_GRID} s grid; round it down first`,
    );
  return pendingLive(leaf, now) ? "scheduled" : "stored";
}

/** The first grid `now` at which a key scheduled with eta `eta` spends. */
export function firstSpendNow(eta: bigint): bigint {
  return gridCeil(eta);
}

export interface PendingResponse {
  /** Keep proving the CANCEL: it can still land before the scheduled key goes live. */
  readonly cancel: boolean;
  /** Sweep every account-owned note to a key-owned address or an account registered beforehand. */
  readonly sweep: boolean;
}

/**
 * The response to a SCHEDULE or RECOVER the wallet did not request, at chain time `chainNow`: cancel until
 * `eta - NOW_TOLERANCE`, and once `eta - SWEEP_LEAD` passes with no CANCEL landed, also sweep (a fresh registration
 * would compete for the same root as the CANCEL).
 */
export function unrequestedPendingResponse(
  pendingEta: bigint,
  chainNow: bigint,
  cancelLanded: boolean,
): PendingResponse {
  assertU64("pendingEta", pendingEta);
  assertU64("chainNow", chainNow);
  if (cancelLanded) return { cancel: false, sweep: false };
  return {
    cancel: chainNow + NOW_TOLERANCE < pendingEta,
    sweep: chainNow + SWEEP_LEAD >= pendingEta,
  };
}

/**
 * With a recovery key set, the latest time the owner checks its slot again: a RECOVER landing just after the last
 * check goes live 48 h later, and the owner needs `SWEEP_LEAD` before that to cancel or sweep. Null without a
 * recovery key, where only the spend key can schedule.
 */
export function nextCheckIn(
  lastCheck: bigint,
  hasRecoveryKey: boolean,
): bigint | null {
  assertU64("lastCheck", lastCheck);
  return hasRecoveryKey ? lastCheck + ROTATION_DELAY - SWEEP_LEAD : null;
}

/** What a guardian (recovery key holder) stores for an account: its slot and account id, never `acc_secret`, `nk` or
 *  a blind, so it can sign a RECOVER and can neither spend nor recognise the account's notes. */
export interface GuardianRecord {
  readonly slot: bigint;
  readonly accountId: bigint;
}
