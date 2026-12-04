// TS mirror of circuits/shared/src/keystore.nr's hashes and mutation rules; MUST match the Noir circuit.

import { Fr } from "@aztec/foundation/fields";
import { AffinePoint, FR_MODULUS } from "../note/grumpkin.js";
import { taggedHash } from "../note/sponge.js";
import { TAG } from "../note/tags.js";
import { KS_DEPTH, KeystoreOp, ROTATION_DELAY, U64_MAX } from "./constants.js";
import { KeystoreInputError, KeystoreTransitionError } from "./errors.js";

export interface KeystoreLeaf {
  readonly accountId: bigint;
  /** x of the account's base nullifier point NK; an address of the account carries NK + rn * G. */
  readonly nkHash: bigint;
  readonly version: bigint;
  readonly spendCommit: bigint;
  readonly recoveryCommit: bigint;
  /** 0 exactly when nothing is scheduled; pendingEta is then 0 too. */
  readonly pendingCommit: bigint;
  readonly pendingEta: bigint;
}

export function assertField(field: string, v: bigint): void {
  if (v < 0n || v >= FR_MODULUS)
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

async function hash(tag: bigint, words: bigint[]): Promise<bigint> {
  return (
    await taggedHash(
      tag,
      words.map((w) => new Fr(w)),
    )
  ).toBigInt();
}

export async function accountId(
  slot: bigint,
  accSecret: bigint,
): Promise<bigint> {
  assertSlot(slot);
  assertField("accSecret", accSecret);
  return hash(TAG.KS_ACCOUNT, [slot, accSecret]);
}

/** Key commitments are salted with the account id, so one key or guardian group never links two accounts. */
export async function keyCommit(
  account: bigint,
  key: AffinePoint,
): Promise<bigint> {
  return hash(TAG.KS_KEY, [account, key.x, key.y]);
}

export async function recoveryCommit(
  account: bigint,
  key: AffinePoint,
): Promise<bigint> {
  return hash(TAG.KS_RECOVERY, [account, key.x, key.y]);
}

export async function leafHash(leaf: KeystoreLeaf): Promise<bigint> {
  assertU64("pendingEta", leaf.pendingEta);
  return hash(TAG.KS_LEAF, [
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
  return hash(TAG.MSG_KEYSTORE, [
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
  spendKey: AffinePoint;
  recoveryKey?: AffinePoint;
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
  if (op === KeystoreOp.Schedule || op === KeystoreOp.Cancel)
    return liveSpendCommit(leaf, now);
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
    case KeystoreOp.Schedule:
    case KeystoreOp.Recover: {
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
    case KeystoreOp.Cancel:
      if (old.pendingCommit === 0n)
        throw new KeystoreTransitionError(op, "no scheduled key to cancel");
      if (now >= old.pendingEta)
        throw new KeystoreTransitionError(op, "scheduled key already live");
      return { ...old, version, pendingCommit: 0n, pendingEta: 0n };
    case KeystoreOp.SetRecovery:
      return { ...old, version, recoveryCommit: newCommit };
    default: {
      const unknown: never = op;
      throw new KeystoreTransitionError(unknown, "unknown keystore op");
    }
  }
}
