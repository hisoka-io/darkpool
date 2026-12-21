// SPDX-License-Identifier: Apache-2.0
// Bigint model of the keystore_register and keystore_rotate statements: the leaf rules of
// packages/circuits/shared/src/keystore.nr (register, rotate), each refusal named, plus the signer's side of the
// low-252-bit challenge rule and the circuit input shapes.
import { type KsLeaf } from "./keystore";
import {
  challengeHash,
  G,
  inv,
  mod,
  mul,
  N,
  OFFSET,
  type Point,
  scalarWord,
  sponge,
  WORD_LIMIT,
  wordBits,
} from "./schnorr";

export const KS_DEPTH = 20;
export const SLOT_LIMIT = 1n << 20n;
export const TWO_64 = 1n << 64n;
export const ROTATION_DELAY = 172800n;
export const OP_SCHEDULE = 0n;
export const OP_RECOVER = 1n;
export const OP_CANCEL = 2n;
export const OP_SET_RECOVERY = 3n;
const COFACTOR = 8n;

/** Capacity-word tags: the first 8 bytes of keccak256 of each label. */
const TAG_KS_ACCOUNT = 0xd926b887a7deee12n; // "hisoka.keystore.account"
const TAG_KS_KEY = 0xf84bee3bae687162n; // "hisoka.keystore.key"
const TAG_KS_RECOVERY = 0x8661e8681e71af35n; // "hisoka.keystore.recovery"
const TAG_KS_LEAF = 0x37b307f3a336d4d7n; // "hisoka.keystore.leaf"
const TAG_MSG_KEYSTORE = 0x1a54c96f63ad84e3n; // "hisoka.keystore.msg"

export type RegisterRule = "slot-range" | "recovery-flag";
export type RotateRule =
  | "slot-range"
  | "now-range"
  | "op-range"
  | "eta-range"
  | "no-recovery-key"
  | "not-authorised"
  | "zero-new-commit"
  | "eta-overflow"
  | "nothing-to-cancel"
  | "already-live";

/** The statement has no witness for these inputs; `rule` names the check that stands in the way. */
export class Refused extends Error {
  constructor(readonly rule: RegisterRule | RotateRule) {
    super(`keystore statement refused: ${rule}`);
  }
}

const NONE: ReadonlySet<string> = new Set();

function check(
  holds: boolean,
  rule: RegisterRule | RotateRule,
  skip: ReadonlySet<string>,
): void {
  if (!holds && !skip.has(rule)) throw new Refused(rule);
}

export const accountId = (slot: bigint, accSecret: bigint): bigint =>
  sponge(TAG_KS_ACCOUNT, [slot, accSecret]);
export const keyCommit = (account: bigint, key: Point): bigint =>
  sponge(TAG_KS_KEY, [account, key[0], key[1]]);
export const recoveryCommit = (account: bigint, key: Point): bigint =>
  sponge(TAG_KS_RECOVERY, [account, key[0], key[1]]);
export const leafHash = (leaf: KsLeaf): bigint =>
  sponge(TAG_KS_LEAF, [...leaf]);
export const actionMessage = (
  chainId: bigint,
  op: bigint,
  slot: bigint,
  oldLeaf: bigint,
  newLeaf: bigint,
): bigint => sponge(TAG_MSG_KEYSTORE, [chainId, op, slot, oldLeaf, newLeaf]);

/** Root of the always-hashing tree with `leaf` at the position named by the low KS_DEPTH bits of `slot`. */
export function sparseRoot(
  leaf: bigint,
  slot: bigint,
  path: readonly bigint[],
): bigint {
  if (path.length !== KS_DEPTH)
    throw new RangeError(
      `keystore path has ${path.length} siblings, expected ${KS_DEPTH}`,
    );
  let cur = leaf;
  for (let level = 0; level < KS_DEPTH; level++) {
    const right = ((slot >> BigInt(level)) & 1n) === 1n;
    cur = sponge(
      0n,
      right
        ? [path[level], cur, BigInt(level)]
        : [cur, path[level], BigInt(level)],
    );
  }
  return cur;
}

export interface Registration {
  readonly slot: bigint;
  readonly path: readonly bigint[];
  readonly accSecret: bigint;
  readonly spendKey: Point;
  readonly hasRecovery: bigint;
  readonly recoveryKey: Point;
}

export interface Registered {
  readonly leaf: KsLeaf;
  /** slot, old_root, new_root, new_leaf, spend_commit, recovery_commit. */
  readonly publicWords: bigint[];
}

/** `skip` names rules left unchecked, which gives the words a circuit without those checks would publish. */
export function register(
  r: Registration,
  skip: ReadonlySet<string> = NONE,
): Registered {
  check(r.slot >= 0n && r.slot < SLOT_LIMIT, "slot-range", skip);
  check(r.hasRecovery === 0n || r.hasRecovery === 1n, "recovery-flag", skip);
  const account = accountId(r.slot, r.accSecret);
  const spend = keyCommit(account, r.spendKey);
  const recovery = mod(r.hasRecovery * recoveryCommit(account, r.recoveryKey));
  const leaf: KsLeaf = [account, 1n, spend, recovery, 0n, 0n];
  const hash = leafHash(leaf);
  return {
    leaf,
    publicWords: [
      r.slot,
      sparseRoot(0n, r.slot, r.path),
      sparseRoot(hash, r.slot, r.path),
      hash,
      spend,
      recovery,
    ],
  };
}

export interface Rotation {
  readonly chainId: bigint;
  readonly slot: bigint;
  readonly now: bigint;
  readonly op: bigint;
  readonly path: readonly bigint[];
  readonly leaf: KsLeaf;
  readonly signer: Point;
  readonly newCommit: bigint;
}

export interface Rotated {
  readonly live: bigint;
  readonly next: KsLeaf;
  readonly oldHash: bigint;
  readonly newHash: bigint;
  /** What the signer signs: the transition, not the root. */
  readonly message: bigint;
  /** chain_id, slot, now, op, old_root, new_root, new_leaf, version, spend_commit, recovery_commit, pending_commit, pending_eta. */
  readonly publicWords: bigint[];
}

/** The commitment of the one key that may spend at `now`: the scheduled key from its eta on, else the stored key. */
export function liveCommit(leaf: KsLeaf, now: bigint): bigint {
  return leaf[4] !== 0n && now >= leaf[5] ? leaf[4] : leaf[2];
}

/**
 * One keystore mutation without its signature. `skip` names rules left unchecked, which gives the words a circuit
 * without those checks would publish; an op outside 0..3 then acts as its low two bits, as a wider split would steer it.
 */
export function rotate(r: Rotation, skip: ReadonlySet<string> = NONE): Rotated {
  check(r.slot >= 0n && r.slot < SLOT_LIMIT, "slot-range", skip);
  check(r.now >= 0n && r.now < TWO_64, "now-range", skip);
  check(r.op >= 0n && r.op <= OP_SET_RECOVERY, "op-range", skip);
  check(r.leaf[5] >= 0n && r.leaf[5] < TWO_64, "eta-range", skip);
  const kind = r.op & 3n;
  const byRecovery = kind === OP_RECOVER || kind === OP_SET_RECOVERY;
  if (byRecovery) check(r.leaf[3] !== 0n, "no-recovery-key", skip);
  const live = liveCommit(r.leaf, r.now);
  const authorised = byRecovery
    ? recoveryCommit(r.leaf[0], r.signer) === r.leaf[3]
    : keyCommit(r.leaf[0], r.signer) === live;
  check(authorised, "not-authorised", skip);

  const account = r.leaf[0];
  const version = mod(r.leaf[1] + 1n);
  let [, , spend, recovery, pending, eta] = r.leaf;
  if (kind === OP_SCHEDULE || kind === OP_RECOVER) {
    check(r.newCommit !== 0n, "zero-new-commit", skip);
    check(r.now + ROTATION_DELAY < TWO_64, "eta-overflow", skip);
    spend = live;
    pending = r.newCommit;
    eta = r.now + ROTATION_DELAY;
  } else if (kind === OP_CANCEL) {
    check(pending !== 0n, "nothing-to-cancel", skip);
    check(r.now < eta, "already-live", skip);
    pending = 0n;
    eta = 0n;
  } else {
    recovery = r.newCommit;
  }
  const next: KsLeaf = [account, version, spend, recovery, pending, eta];
  const oldHash = leafHash(r.leaf);
  const newHash = leafHash(next);
  return {
    live,
    next,
    oldHash,
    newHash,
    message: actionMessage(r.chainId, r.op, r.slot, oldHash, newHash),
    publicWords: [
      r.chainId,
      r.slot,
      r.now,
      r.op,
      sparseRoot(oldHash, r.slot, r.path),
      sparseRoot(newHash, r.slot, r.path),
      newHash,
      version,
      spend,
      recovery,
      pending,
      eta,
    ],
  };
}

export interface KeyPair {
  readonly sk: bigint;
  readonly pk: Point;
}

export const keyPair = (sk: bigint): KeyPair => ({
  sk: mod(sk, N),
  pk: mul(mod(sk, N), G),
});

/** The witness Q with [8]Q = p for a point p of the prime-order subgroup. */
export const eighth = (p: Point): Point => mul(inv(COFACTOR, N), p);

export interface ActionSignature {
  readonly sigR: Point;
  /** The integer challenge 2^251 + 1 + (c mod 2^252), not reduced mod N. */
  readonly challenge: bigint;
  readonly z: bigint;
}

/**
 * Signs m with nonce k for the stated key `pk`: z = k + e * sk mod N with e taken from the hash over `pk`. `pk` is
 * [sk]G for an honest signer; a forger states another point and needs [e]pk = [e * sk]G for the equation to hold.
 */
export function signAs(
  pk: Point,
  sk: bigint,
  k: bigint,
  m: bigint,
): ActionSignature {
  const sigR = mul(mod(k, N), G);
  const challenge = OFFSET + (challengeHash(pk, sigR, m) % WORD_LIMIT);
  return { sigR, challenge, z: mod(k + challenge * sk, N) };
}

export type Signals = { [signal: string]: bigint | bigint[] };

export function registerInput(r: Registration): Signals {
  return {
    slot_in: r.slot,
    path: [...r.path],
    acc_secret: r.accSecret,
    spend_key: [...r.spendKey],
    has_recovery: r.hasRecovery,
    recovery_key: [...r.recoveryKey],
  };
}

/** `zWord` is the 252-bit word of the response: z itself as scalarWord(z), or that plus N when it still fits. */
export function rotateInput(
  r: Rotation,
  signerEighth: Point,
  sigR: Point,
  zWord: bigint,
): Signals {
  return {
    chain_id_in: r.chainId,
    slot_in: r.slot,
    now_in: r.now,
    op_in: r.op,
    path: [...r.path],
    leaf: [...r.leaf],
    signer: [...r.signer],
    signer_eighth: [...signerEighth],
    sig_r: [...sigR],
    sig_z_bits: wordBits(zWord),
    new_commit: r.newCommit,
  };
}

export const responseWord = (z: bigint): bigint => scalarWord(z);
