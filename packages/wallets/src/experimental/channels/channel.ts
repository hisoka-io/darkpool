// Unidirectional payment channel over a shielded channel note (Spilman construction): the payer signs
// cumulative balances, the payee closes with the highest one before expiry, the payer refunds at or after
// expiry. Amounts only grow, so the payee never needs a dispute path and the payer never needs a watcher.
// Signatures are single-signer Schnorr on BabyJubJub with the FROST-BABYJUBJUB-POSEIDON2-v1 challenge, so the
// in-circuit verify_frost_spend accepts them unchanged.

import { Fr } from "@aztec/foundation/fields";
import { inCurve } from "@zk-kit/baby-jubjub";
import { bjjCiphersuite, encodeMessage } from "../../frost/ciphersuites/bjj.js";
import { verify, type Signature } from "../../frost/frost.js";
import { poseidon2 } from "../../tss/hashToScalar.js";
import { pubkeyOwner } from "../../note/keys.js";
import { NOTE_VERSION, type Note } from "../../note/note.js";
import {
  type Point,
  BASE8,
  SUBORDER,
  inSubgroupNonId,
  isIdentity,
  scalarMul,
} from "../../tss/bjj.js";

/** keccak256("hisoka.channel.update.v1") mod BN254 Fr. */
export const CHANNEL_UPDATE_DOMAIN =
  0x0b5dc10b2a8740b98ef18e7ad5da291791c9503cb2f3b7e1ba313bc3bfcd1f62n;

/** keccak256("hisoka.channel.terms.v1") mod BN254 Fr. */
export const CHANNEL_TERMS_DOMAIN =
  0x13c28fed42f074f0476a92e718249992e3c7161974f5bb1d0574979e09464891n;

const U128_MAX = (1n << 128n) - 1n;

/** The reserved CONDITIONAL note type; only a channel circuit opens it. */
export const NOTE_TYPE_CHANNEL = 2n;

export type ChannelErrorCode =
  | "INVALID_TERMS"
  | "INVALID_AMOUNT"
  | "OVER_CAPACITY"
  | "NOT_MONOTONE"
  | "BAD_SIGNATURE"
  | "PAST_DEADLINE"
  | "NOT_OPEN"
  | "NOT_EXPIRED"
  | "INVALID_NONCE"
  | "NOTHING_TO_CLOSE";

export class ChannelError extends Error {
  constructor(
    readonly code: ChannelErrorCode,
    detail: string,
  ) {
    super(`channel ${code}: ${detail}`);
    this.name = "ChannelError";
  }
}

/** Fixed at open; `conditionsHash(terms)` is the channel note's conditions_hash. */
export interface ChannelTerms {
  assetId: bigint;
  capacity: bigint;
  payerPub: Point;
  payeePub: Point;
  refundOwner: bigint;
  /** Unix seconds: closes need block.timestamp < expiry, refunds need block.timestamp >= expiry. */
  expiry: bigint;
}

export interface BalanceUpdate {
  /** The channel note's leaf: unique per channel, so an update never replays across channels. */
  channelLeaf: bigint;
  cumulative: bigint;
  signature: Signature<Point>;
}

export type ChannelPhase = "open" | "closed" | "refunded";

function assertTerms(terms: ChannelTerms): void {
  if (terms.capacity <= 0n || terms.capacity > U128_MAX)
    throw new ChannelError(
      "INVALID_TERMS",
      `capacity ${terms.capacity} outside (0, 2^128)`,
    );
  if (!inSubgroupNonId(terms.payerPub))
    throw new ChannelError(
      "INVALID_TERMS",
      "payer key not a non-identity prime-subgroup point",
    );
  if (!inSubgroupNonId(terms.payeePub))
    throw new ChannelError(
      "INVALID_TERMS",
      "payee key not a non-identity prime-subgroup point",
    );
  if (terms.refundOwner === 0n)
    throw new ChannelError("INVALID_TERMS", "refund owner must be non-zero");
  if (terms.expiry <= 0n)
    throw new ChannelError(
      "INVALID_TERMS",
      `expiry ${terms.expiry} must be positive`,
    );
}

export async function conditionsHash(terms: ChannelTerms): Promise<bigint> {
  return poseidon2([
    CHANNEL_TERMS_DOMAIN,
    terms.payerPub[0],
    terms.payerPub[1],
    terms.payeePub[0],
    terms.payeePub[1],
    terms.refundOwner,
    terms.expiry,
  ]);
}

/** The note that locks `capacity`: owned by the payee key, ruled by the terms. */
export async function channelNote(
  terms: ChannelTerms,
  psi: bigint,
): Promise<Note> {
  assertTerms(terms);
  return {
    noteVersion: NOTE_VERSION,
    assetId: new Fr(terms.assetId),
    noteType: new Fr(NOTE_TYPE_CHANNEL),
    conditionsHash: new Fr(await conditionsHash(terms)),
    value: terms.capacity,
    owner: await pubkeyOwner(terms.payeePub),
    psi: new Fr(psi),
    parents: new Fr(0n),
  };
}

export async function updateMessage(
  channelLeaf: bigint,
  cumulative: bigint,
): Promise<bigint> {
  return poseidon2([CHANNEL_UPDATE_DOMAIN, channelLeaf, cumulative]);
}

/** `random32` MUST be 32 fresh CSPRNG bytes per signature; it is hedged with the key, never derived alone. */
export async function signUpdate(
  payerSecret: bigint,
  channelLeaf: bigint,
  cumulative: bigint,
  random32: Uint8Array,
): Promise<BalanceUpdate> {
  if (random32.length !== 32)
    throw new ChannelError(
      "INVALID_NONCE",
      `nonce randomness is ${random32.length} bytes, need 32`,
    );
  const payerPub = scalarMul(payerSecret, BASE8);
  const msg = encodeMessage(await updateMessage(channelLeaf, cumulative));
  const k = await bjjCiphersuite.nonceScalar(random32, payerSecret);
  const R = scalarMul(k, BASE8);
  const e = await bjjCiphersuite.challenge(R, payerPub, msg);
  const z = (k + e * payerSecret) % SUBORDER;
  return { channelLeaf, cumulative, signature: { R, z } };
}

/** Accepts exactly the signatures the close circuit accepts, so a stored update is always closable. */
export async function verifyUpdate(
  payerPub: Point,
  update: BalanceUpdate,
): Promise<boolean> {
  const { R, z } = update.signature;
  if (!inCurve(R) || isIdentity(R)) return false;
  if (z <= 0n || z >= SUBORDER) return false;
  const msg = encodeMessage(
    await updateMessage(update.channelLeaf, update.cumulative),
  );
  return verify(bjjCiphersuite, payerPub, msg, update.signature);
}

export class PayerChannel {
  private paid = 0n;
  private phase: ChannelPhase = "open";

  constructor(
    readonly terms: ChannelTerms,
    readonly channelLeaf: bigint,
    private readonly payerSecret: bigint,
  ) {
    assertTerms(terms);
    const derived = scalarMul(payerSecret, BASE8);
    if (derived[0] !== terms.payerPub[0] || derived[1] !== terms.payerPub[1])
      throw new ChannelError(
        "INVALID_TERMS",
        "payer secret does not match terms.payerPub",
      );
  }

  get cumulative(): bigint {
    return this.paid;
  }

  get state(): ChannelPhase {
    return this.phase;
  }

  /** Signs `cumulative + amount`. Refuses at or after expiry: the payee could not close it in time. */
  async pay(
    amount: bigint,
    nowSec: bigint,
    random32: Uint8Array,
  ): Promise<BalanceUpdate> {
    if (this.phase !== "open")
      throw new ChannelError("NOT_OPEN", `channel is ${this.phase}`);
    if (amount <= 0n)
      throw new ChannelError(
        "INVALID_AMOUNT",
        `amount ${amount} must be positive`,
      );
    if (nowSec >= this.terms.expiry)
      throw new ChannelError(
        "PAST_DEADLINE",
        `now ${nowSec} >= expiry ${this.terms.expiry}`,
      );
    const next = this.paid + amount;
    if (next > this.terms.capacity)
      throw new ChannelError(
        "OVER_CAPACITY",
        `cumulative ${next} > capacity ${this.terms.capacity}`,
      );
    const update = await signUpdate(
      this.payerSecret,
      this.channelLeaf,
      next,
      random32,
    );
    this.paid = next;
    return update;
  }

  /** The payer's exit: the whole capacity returns to refundOwner once the payee missed the deadline. */
  refund(nowSec: bigint): { value: bigint; owner: bigint } {
    if (this.phase !== "open")
      throw new ChannelError("NOT_OPEN", `channel is ${this.phase}`);
    if (nowSec < this.terms.expiry)
      throw new ChannelError(
        "NOT_EXPIRED",
        `now ${nowSec} < expiry ${this.terms.expiry}`,
      );
    this.phase = "refunded";
    return { value: this.terms.capacity, owner: this.terms.refundOwner };
  }

  /** Called when the wallet sees the channel note's nullifier spent by a close. */
  observeClosed(): void {
    this.phase = "closed";
  }
}

export interface CloseWitness {
  terms: ChannelTerms;
  update: BalanceUpdate;
  payeeValue: bigint;
  refundValue: bigint;
}

export class PayeeChannel {
  private best: BalanceUpdate | undefined;
  private phase: ChannelPhase = "open";

  /** `closeMarginSec`: time the payee keeps to prove and land a close before expiry. */
  constructor(
    readonly terms: ChannelTerms,
    readonly channelLeaf: bigint,
    readonly closeMarginSec: bigint,
  ) {
    assertTerms(terms);
    if (closeMarginSec <= 0n || closeMarginSec >= terms.expiry)
      throw new ChannelError(
        "INVALID_TERMS",
        `close margin ${closeMarginSec} must be positive and below expiry`,
      );
  }

  get deadline(): bigint {
    return this.terms.expiry - this.closeMarginSec;
  }

  get cumulative(): bigint {
    return this.best?.cumulative ?? 0n;
  }

  get state(): ChannelPhase {
    return this.phase;
  }

  /** Returns the newly credited amount. Serve only after this resolves. */
  async accept(update: BalanceUpdate, nowSec: bigint): Promise<bigint> {
    if (this.phase !== "open")
      throw new ChannelError("NOT_OPEN", `channel is ${this.phase}`);
    if (nowSec >= this.deadline)
      throw new ChannelError(
        "PAST_DEADLINE",
        `now ${nowSec} >= close deadline ${this.deadline}`,
      );
    if (update.channelLeaf !== this.channelLeaf)
      throw new ChannelError(
        "BAD_SIGNATURE",
        "update is for another channel leaf",
      );
    if (update.cumulative > this.terms.capacity)
      throw new ChannelError(
        "OVER_CAPACITY",
        `cumulative ${update.cumulative} > capacity ${this.terms.capacity}`,
      );
    const prior = this.cumulative;
    if (update.cumulative <= prior)
      throw new ChannelError(
        "NOT_MONOTONE",
        `cumulative ${update.cumulative} <= accepted ${prior}`,
      );
    if (!(await verifyUpdate(this.terms.payerPub, update)))
      throw new ChannelError(
        "BAD_SIGNATURE",
        `payer signature invalid for cumulative ${update.cumulative}`,
      );
    this.best = update;
    return update.cumulative - prior;
  }

  /** True once the payee must stop serving and close to keep what it earned. */
  mustClose(nowSec: bigint): boolean {
    return (
      this.phase === "open" &&
      this.best !== undefined &&
      nowSec >= this.deadline
    );
  }

  /** The private inputs the close proof consumes; outputs split capacity into payee and refund. */
  closeWitness(nowSec: bigint): CloseWitness {
    if (this.phase !== "open")
      throw new ChannelError("NOT_OPEN", `channel is ${this.phase}`);
    if (this.best === undefined)
      throw new ChannelError("NOTHING_TO_CLOSE", "no accepted update to close");
    if (nowSec >= this.terms.expiry)
      throw new ChannelError(
        "PAST_DEADLINE",
        `now ${nowSec} >= expiry ${this.terms.expiry}: only the refund path remains`,
      );
    return {
      terms: this.terms,
      update: this.best,
      payeeValue: this.best.cumulative,
      refundValue: this.terms.capacity - this.best.cumulative,
    };
  }

  observeClosed(): void {
    this.phase = "closed";
  }
}
