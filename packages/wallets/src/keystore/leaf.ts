// TS mirror of keystore_lib's hashes and mutation rules; MUST match the Noir circuit byte-for-byte.

import { poseidon2 } from "../tss/hashToScalar.js";
import type { Point } from "../tss/bjj.js";
import {
  ACCOUNT_DOMAIN,
  ACTION_KEYSTORE,
  BN254_FR,
  KEY_DOMAIN,
  KS_DEPTH,
  KeystoreOp,
  LEAF_DOMAIN,
  OWNER_ACCOUNT_DOMAIN,
  RECOVERY_DOMAIN,
  ROTATION_DELAY,
  U64_MAX,
} from "./constants.js";
import { KeystoreInputError, KeystoreTransitionError } from "./errors.js";

export interface KeystoreLeaf {
  readonly accountId: bigint;
  readonly nkHash: bigint;
  readonly version: bigint;
  readonly spendCommit: bigint;
  readonly recoveryCommit: bigint;
  /** 0 exactly when nothing is scheduled; pendingEta is then 0 too. */
  readonly pendingCommit: bigint;
  readonly pendingEta: bigint;
}

export function assertField(field: string, v: bigint): void {
  if (v < 0n || v >= BN254_FR)
    throw new KeystoreInputError(field, `${v} is not a BN254 field element`);
}

export function assertSlot(slot: bigint): void {
  if (slot < 0n || slot >= 1n << BigInt(KS_DEPTH))
    throw new KeystoreInputError(
      "slot",
      `${slot} is outside the depth-${KS_DEPTH} tree [0, 2^${KS_DEPTH})`,
    );
}

export function assertU64(field: string, v: bigint): void {
  if (v < 0n || v > U64_MAX)
    throw new KeystoreInputError(field, `${v} does not fit in u64`);
}

export async function accountId(
  slot: bigint,
  accSecret: bigint,
): Promise<bigint> {
  assertSlot(slot);
  assertField("accSecret", accSecret);
  return poseidon2([ACCOUNT_DOMAIN, slot, accSecret]);
}

/** The owner a payer is given for an account: the account kind of the typed owner slot, one blind per address. */
export async function accountOwner(
  account: bigint,
  blind: bigint,
): Promise<bigint> {
  assertField("blind", blind);
  return poseidon2([OWNER_ACCOUNT_DOMAIN, account, blind]);
}

export async function keyCommit(account: bigint, key: Point): Promise<bigint> {
  return poseidon2([KEY_DOMAIN, account, key[0], key[1]]);
}

export async function recoveryCommit(
  account: bigint,
  key: Point,
): Promise<bigint> {
  return poseidon2([RECOVERY_DOMAIN, account, key[0], key[1]]);
}

export async function leafHash(leaf: KeystoreLeaf): Promise<bigint> {
  assertU64("pendingEta", leaf.pendingEta);
  return poseidon2([
    LEAF_DOMAIN,
    leaf.accountId,
    leaf.nkHash,
    leaf.version,
    leaf.spendCommit,
    leaf.recoveryCommit,
    leaf.pendingCommit,
    leaf.pendingEta,
  ]);
}

/** What a mutation's signer signs (the circuit's action_message). */
export async function actionMessage(args: {
  chainId: bigint;
  op: KeystoreOp;
  slot: bigint;
  oldLeaf: bigint;
  newLeaf: bigint;
}): Promise<bigint> {
  assertSlot(args.slot);
  return poseidon2([
    ACTION_KEYSTORE,
    args.chainId,
    BigInt(args.op),
    args.slot,
    args.oldLeaf,
    args.newLeaf,
  ]);
}

export function pendingLive(leaf: KeystoreLeaf, now: bigint): boolean {
  return leaf.pendingCommit !== 0n && now >= leaf.pendingEta;
}

/** Commitment of the one key that may spend at `now`. */
export function liveSpendCommit(leaf: KeystoreLeaf, now: bigint): bigint {
  return pendingLive(leaf, now) ? leaf.pendingCommit : leaf.spendCommit;
}

/** The first leaf `register` writes. */
export async function registrationLeaf(args: {
  slot: bigint;
  accSecret: bigint;
  nkHash: bigint;
  spendKey: Point;
  recoveryKey?: Point;
}): Promise<KeystoreLeaf> {
  assertField("nkHash", args.nkHash);
  const account = await accountId(args.slot, args.accSecret);
  return {
    accountId: account,
    nkHash: args.nkHash,
    version: 1n,
    spendCommit: await keyCommit(account, args.spendKey),
    recoveryCommit:
      args.recoveryKey === undefined
        ? 0n
        : await recoveryCommit(account, args.recoveryKey),
    pendingCommit: 0n,
    pendingEta: 0n,
  };
}

/** The commitment the signer of `op` must open at `now`, or a typed error where the circuit rejects. */
export function authorisedCommit(
  op: KeystoreOp,
  leaf: KeystoreLeaf,
  now: bigint,
): bigint {
  if (op === KeystoreOp.Schedule) return liveSpendCommit(leaf, now);
  if (leaf.recoveryCommit === 0n)
    throw new KeystoreTransitionError(op, "account has no recovery key");
  return leaf.recoveryCommit;
}

/** The leaf the rotate circuit writes for `op`; throws where the circuit would reject. */
export function nextLeaf(
  op: KeystoreOp,
  old: KeystoreLeaf,
  now: bigint,
  newCommit: bigint,
): KeystoreLeaf {
  assertU64("now", now);
  assertField("newCommit", newCommit);
  authorisedCommit(op, old, now);
  const version = old.version + 1n;
  switch (op) {
    case KeystoreOp.Schedule: {
      if (newCommit === 0n)
        throw new KeystoreTransitionError(
          op,
          "scheduled key commitment must be non-zero",
        );
      const eta = now + ROTATION_DELAY;
      assertU64("pendingEta", eta);
      return {
        ...old,
        version,
        spendCommit: liveSpendCommit(old, now),
        pendingCommit: newCommit,
        pendingEta: eta,
      };
    }
    case KeystoreOp.Recover:
      if (newCommit === 0n)
        throw new KeystoreTransitionError(
          op,
          "recovered key commitment must be non-zero",
        );
      return {
        ...old,
        version,
        spendCommit: newCommit,
        pendingCommit: 0n,
        pendingEta: 0n,
      };
    case KeystoreOp.Cancel:
      if (old.pendingCommit === 0n)
        throw new KeystoreTransitionError(op, "no scheduled key to cancel");
      if (now >= old.pendingEta)
        throw new KeystoreTransitionError(
          op,
          "scheduled key already live; recover instead",
        );
      return { ...old, version, pendingCommit: 0n, pendingEta: 0n };
    case KeystoreOp.SetRecovery:
      return { ...old, version, recoveryCommit: newCommit };
    default: {
      const unknown: never = op;
      throw new KeystoreTransitionError(unknown, "unknown keystore op");
    }
  }
}
