// Unidirectional payment channel over a shielded channel note (Spilman construction, bitcoin-dev, April 2013; the
// CLTV refund form of BIP 65): the payer signs cumulative balances, the payee closes with the highest one before
// expiry, the payer refunds at or after expiry. Amounts only grow, so the payee never needs a dispute path and the
// payer never needs a watcher. Signatures are single-signer Schnorr on BabyJubJub with the
// FROST-BABYJUBJUB-POSEIDON2-v1 challenge, so the in-circuit verify_frost_spend accepts them unchanged.

import { Fr } from "@aztec/foundation/fields";
import { inCurve } from "@zk-kit/baby-jubjub";
import { bjjCiphersuite, encodeMessage } from "../../frost/ciphersuites/bjj.js";
import { verify, type Signature } from "../../frost/frost.js";
import { TREE_DEPTH } from "../../merkle/genesis.js";
import { poseidon2 } from "../../tss/hashToScalar.js";
import { isEvenY, pubkeyOwner } from "../../note/keys.js";
import { NOTE_VERSION, leaf, type Note } from "../../note/note.js";
import { foldPath, WitnessSourceError } from "../../tx/witnessSources.js";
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

/** The pool's fixed exit rule: no exit waits more than 72 h, so no channel locks capacity longer. */
export const CHANNEL_MAX_LIFETIME_SEC = 72n * 3600n;

const U128_MAX = (1n << 128n) - 1n;
const MAX_LEAF_INDEX = 1n << BigInt(TREE_DEPTH);

/** The reserved CONDITIONAL note type; only a channel circuit opens it. */
export const NOTE_TYPE_CHANNEL = 2n;

export type ChannelErrorCode =
  | "INVALID_TERMS"
  | "INVALID_AMOUNT"
  | "OVER_CAPACITY"
  | "NOT_MONOTONE"
  | "WRONG_INCREMENT"
  | "BAD_SIGNATURE"
  | "BAD_ACK"
  | "PAST_DEADLINE"
  | "NOT_IN_TREE"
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
  /** The close mints the refund as an incoming note to this key, so it must pass the mint's key checks. */
  refundPub: Point;
  /** Unix seconds: a close proves close_time < expiry, a refund proves expiry <= refund_time. */
  expiry: bigint;
}

/** What the payer sends the payee at open, checked against a root the payee read from the pool. */
export interface ChannelOpening {
  psi: bigint;
  leafIndex: bigint;
  path: readonly bigint[];
  knownRoot: bigint;
}

export interface BalanceUpdate {
  /** The channel note's leaf: unique per channel, so an update never replays across channels. */
  channelLeaf: bigint;
  cumulative: bigint;
  signature: Signature<Point>;
}

export type ChannelPhase = "open" | "closed" | "refunded";

/** Every key check the close circuit makes, so a leaf these terms produce is always closable. */
function assertKeys(terms: ChannelTerms): void {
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
  if (!inSubgroupNonId(terms.refundPub))
    throw new ChannelError(
      "INVALID_TERMS",
      "refund key not a non-identity prime-subgroup point",
    );
  if (!isEvenY(terms.refundPub))
    throw new ChannelError(
      "INVALID_TERMS",
      "refund key has odd y: the close mints the refund to an even-y tag only",
    );
  if (terms.expiry <= 0n)
    throw new ChannelError(
      "INVALID_TERMS",
      `expiry ${terms.expiry} must be positive`,
    );
}

function assertLifetime(terms: ChannelTerms, nowSec: bigint): void {
  if (terms.expiry <= nowSec)
    throw new ChannelError(
      "INVALID_TERMS",
      `expiry ${terms.expiry} is not after now ${nowSec}`,
    );
  if (terms.expiry - nowSec > CHANNEL_MAX_LIFETIME_SEC)
    throw new ChannelError(
      "INVALID_TERMS",
      `lifetime ${terms.expiry - nowSec}s exceeds the ${CHANNEL_MAX_LIFETIME_SEC}s exit bound`,
    );
}

export async function conditionsHash(terms: ChannelTerms): Promise<bigint> {
  return poseidon2([
    CHANNEL_TERMS_DOMAIN,
    terms.payerPub[0],
    terms.payerPub[1],
    terms.payeePub[0],
    terms.payeePub[1],
    (await pubkeyOwner(terms.refundPub)).toBigInt(),
    terms.expiry,
  ]);
}

/** The note that locks `capacity`: owned by the payee key, ruled by the terms. */
export async function channelNote(
  terms: ChannelTerms,
  psi: bigint,
): Promise<Note> {
  assertKeys(terms);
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

export async function channelLeaf(
  terms: ChannelTerms,
  psi: bigint,
): Promise<bigint> {
  return (await leaf(await channelNote(terms, psi))).toBigInt();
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

/** Accepts only signatures the close circuit accepts (strict equation; the circuit checks the cofactored one). */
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

/**
 * One update in flight: each payment signs `acknowledged + amount`, so a lost update or a lost acknowledgement
 * never charges the payer for a request the payee did not serve. The payee's acknowledgement resyncs the two.
 */
export class PayerChannel {
  private acked = 0n;
  private signedMax = 0n;
  private phase: ChannelPhase = "open";

  private constructor(
    readonly terms: ChannelTerms,
    readonly channelLeaf: bigint,
    private readonly refundOwner: bigint,
    private readonly payerSecret: bigint,
  ) {}

  static async open(
    terms: ChannelTerms,
    psi: bigint,
    payerSecret: bigint,
    nowSec: bigint,
  ): Promise<PayerChannel> {
    assertKeys(terms);
    assertLifetime(terms, nowSec);
    const derived = scalarMul(payerSecret, BASE8);
    if (derived[0] !== terms.payerPub[0] || derived[1] !== terms.payerPub[1])
      throw new ChannelError(
        "INVALID_TERMS",
        "payer secret does not match terms.payerPub",
      );
    return new PayerChannel(
      terms,
      await channelLeaf(terms, psi),
      (await pubkeyOwner(terms.refundPub)).toBigInt(),
      payerSecret,
    );
  }

  /** The balance the payee confirmed. */
  get acknowledged(): bigint {
    return this.acked;
  }

  /** The most the payee can close with: the highest balance ever signed. */
  get exposure(): bigint {
    return this.signedMax;
  }

  get state(): ChannelPhase {
    return this.phase;
  }

  /** Signs `acknowledged + amount`. Refuses at or after expiry: the payee could not close it in time. */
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
    const next = this.acked + amount;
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
    if (next > this.signedMax) this.signedMax = next;
    return update;
  }

  /** Applies the payee's reported balance; it can never exceed what the payer signed. */
  acknowledge(payeeCumulative: bigint): void {
    if (payeeCumulative < this.acked || payeeCumulative > this.signedMax)
      throw new ChannelError(
        "BAD_ACK",
        `payee reports ${payeeCumulative}, outside [${this.acked}, ${this.signedMax}]`,
      );
    this.acked = payeeCumulative;
  }

  /** The payer's exit: the whole capacity returns to the refund key once the payee missed the deadline. */
  refund(nowSec: bigint): { value: bigint; owner: bigint } {
    if (this.phase !== "open")
      throw new ChannelError("NOT_OPEN", `channel is ${this.phase}`);
    if (nowSec < this.terms.expiry)
      throw new ChannelError(
        "NOT_EXPIRED",
        `now ${nowSec} < expiry ${this.terms.expiry}`,
      );
    this.phase = "refunded";
    return { value: this.terms.capacity, owner: this.refundOwner };
  }

  /** Called when the wallet sees the channel note's nullifier spent by a close. */
  observeClosed(): void {
    this.phase = "closed";
  }
}

export interface CloseWitness {
  terms: ChannelTerms;
  psi: bigint;
  leafIndex: bigint;
  path: readonly bigint[];
  update: BalanceUpdate;
  payeeValue: bigint;
  refundValue: bigint;
}

export class PayeeChannel {
  private best: BalanceUpdate | undefined;
  private phase: ChannelPhase = "open";

  private constructor(
    readonly terms: ChannelTerms,
    private readonly opening: ChannelOpening,
    readonly channelLeaf: bigint,
    readonly closeMarginSec: bigint,
  ) {}

  /**
   * Serves nothing until the opening recomputes the channel leaf from the terms and folds it to `knownRoot`, a
   * root the payee read from the pool's root history; `closeMarginSec` is the time kept to prove and land a close.
   */
  static async open(
    terms: ChannelTerms,
    opening: ChannelOpening,
    closeMarginSec: bigint,
    nowSec: bigint,
  ): Promise<PayeeChannel> {
    assertKeys(terms);
    assertLifetime(terms, nowSec);
    if (closeMarginSec <= 0n || closeMarginSec >= terms.expiry - nowSec)
      throw new ChannelError(
        "INVALID_TERMS",
        `close margin ${closeMarginSec} must be positive and below the remaining lifetime`,
      );
    if (opening.leafIndex < 0n || opening.leafIndex >= MAX_LEAF_INDEX)
      throw new ChannelError(
        "NOT_IN_TREE",
        `leaf index ${opening.leafIndex} outside [0, 2^${TREE_DEPTH})`,
      );
    if (opening.path.length !== TREE_DEPTH)
      throw new ChannelError(
        "NOT_IN_TREE",
        `path has ${opening.path.length} siblings, need ${TREE_DEPTH}`,
      );
    const leafValue = await channelLeaf(terms, opening.psi);
    let root: bigint;
    try {
      root = (
        await foldPath(
          new Fr(leafValue),
          Number(opening.leafIndex),
          opening.path.map((s) => new Fr(s)),
        )
      ).toBigInt();
    } catch (e) {
      if (e instanceof WitnessSourceError)
        throw new ChannelError("NOT_IN_TREE", e.message);
      throw e;
    }
    if (root !== opening.knownRoot)
      throw new ChannelError(
        "NOT_IN_TREE",
        `channel leaf at index ${opening.leafIndex} folds to ${root.toString(16)}, not the known root`,
      );
    return new PayeeChannel(terms, opening, leafValue, closeMarginSec);
  }

  get deadline(): bigint {
    return this.terms.expiry - this.closeMarginSec;
  }

  /** Also the acknowledgement the payee returns after every update, accepted or not. */
  get cumulative(): bigint {
    return this.best?.cumulative ?? 0n;
  }

  get state(): ChannelPhase {
    return this.phase;
  }

  /** Accepts an update that raises the balance by exactly `price`. Serve only after this resolves. */
  async accept(
    update: BalanceUpdate,
    price: bigint,
    nowSec: bigint,
  ): Promise<bigint> {
    if (this.phase !== "open")
      throw new ChannelError("NOT_OPEN", `channel is ${this.phase}`);
    if (price <= 0n)
      throw new ChannelError(
        "INVALID_AMOUNT",
        `price ${price} must be positive`,
      );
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
    if (update.cumulative - prior !== price)
      throw new ChannelError(
        "WRONG_INCREMENT",
        `update raises ${prior} by ${update.cumulative - prior}, price is ${price}`,
      );
    if (!(await verifyUpdate(this.terms.payerPub, update)))
      throw new ChannelError(
        "BAD_SIGNATURE",
        `payer signature invalid for cumulative ${update.cumulative}`,
      );
    this.best = update;
    return price;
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
      psi: this.opening.psi,
      leafIndex: this.opening.leafIndex,
      path: this.opening.path,
      update: this.best,
      payeeValue: this.best.cumulative,
      refundValue: this.terms.capacity - this.best.cumulative,
    };
  }

  observeClosed(): void {
    this.phase = "closed";
  }
}
