import { Fr } from "@aztec/foundation/fields";
import type { Point } from "@zk-kit/baby-jubjub";
import { Poseidon } from "../crypto/Poseidon.js";
import { deriveCek } from "../crypto/kem.js";
import { demDecrypt, demEncrypt } from "../crypto/dem.js";
import { BJJ_SUBGROUP_ORDER } from "../crypto/constants.js";
import { computeNullifier, computePsi } from "../note/nullifier.js";
import {
  leaf,
  NOTE_TYPE_STANDARD,
  NOTE_VERSION,
  packParents,
  type Note,
} from "../note/note.js";
import { isEvenY, publicKey } from "../note/keys.js";

/**
 * Order notes filled while the maker is offline: the TypeScript half of the experimental `order_fill` circuit
 * (packages/circuits-experimental/order_fill). Every value here is byte-identical to that circuit.
 *
 * An order is a CONDITIONAL note whose conditions_hash commits to `OrderTerms`. A fill spends it, pays the maker
 * ceil(fill * priceNum / priceDen) of the buy asset into a payback note, and re-posts the rest as a remainder order.
 * Both maker outputs take their ephemeral from (orderSeed, order nullifier), so the maker and the order book
 * recover them from the chain alone.
 *
 * Provenance: the idea of output secrets derived from an order seed, with no spend key at claim, follows Penumbra's
 * SwapClaim (penumbra-zone/penumbra@36a31c1, docs/protocol/src/dex/swap.md). The concrete derivation here (Poseidon2
 * over the seed, the order nullifier and a rejection-sampled u8 counter, under the BabyJubJub subgroup and even-y
 * rules) is new and awaits outside cryptographic review.
 */

export const NOTE_TYPE_CONDITIONAL = 2n;
/** keccak256("hisoka.order.v1") % BN254_Fr */
export const ORDER_RULE_DOMAIN = new Fr(
  0x05e2448feacc16d8aba05f72d50955b9e648a80145a29691cc4cdce0ae61be86n,
);
/** keccak256("hisoka.order.payback.v1") % BN254_Fr */
export const PAYBACK_EPH_DOMAIN = new Fr(
  0x19838d289ffdf541070ffc8cd5ec3592afb268b27d465b0b66ad1cabfb70546bn,
);
/** keccak256("hisoka.order.remainder.v1") % BN254_Fr */
export const REMAINDER_EPH_DOMAIN = new Fr(
  0x228e1db002b64f41472f150e34774a5d5d694c68d5d64708b2ba6a63f90b1778n,
);
/** The circuit's counter is a u8. */
export const ORDER_CTR_RANGE = 256;

const U64_LIMIT = 1n << 64n;
const U128_LIMIT = 1n << 128n;

export interface OrderTerms {
  buyAsset: Fr;
  priceNum: bigint;
  priceDen: bigint;
  minFill: bigint;
  expiry: bigint;
  paybackOwner: Fr;
  orderSeed: Fr;
}

export type OrderErrorReason =
  | "TERMS_RANGE"
  | "NOT_AN_ORDER"
  | "TERMS_MISMATCH"
  | "FILL_ZERO"
  | "OVERFILL"
  | "BELOW_MINIMUM"
  | "NO_ACCEPTED_COUNTER"
  | "OUTPUT_NOT_FOUND";

export class OrderError extends Error {
  constructor(
    public readonly reason: OrderErrorReason,
    message: string,
  ) {
    super(message);
    this.name = "OrderError";
  }
}

function assertTerms(t: OrderTerms): void {
  if (t.priceNum <= 0n || t.priceNum >= U64_LIMIT)
    throw new OrderError(
      "TERMS_RANGE",
      `priceNum must be in (0, 2^64): ${t.priceNum}`,
    );
  if (t.priceDen <= 0n || t.priceDen >= U64_LIMIT)
    throw new OrderError(
      "TERMS_RANGE",
      `priceDen must be in (0, 2^64): ${t.priceDen}`,
    );
  if (t.minFill <= 0n || t.minFill >= U128_LIMIT)
    throw new OrderError(
      "TERMS_RANGE",
      `minFill must be in (0, 2^128): ${t.minFill}`,
    );
}

/** conditions_hash of an order note; byte-identical to Noir `OrderTerms::hash`. */
export async function orderTermsHash(t: OrderTerms): Promise<Fr> {
  assertTerms(t);
  return Poseidon.hash([
    ORDER_RULE_DOMAIN,
    t.buyAsset,
    new Fr(t.priceNum),
    new Fr(t.priceDen),
    new Fr(t.minFill),
    new Fr(t.expiry),
    t.paybackOwner,
    t.orderSeed,
  ]);
}

/** Candidate ephemeral for counter `ctr`; byte-identical to Noir `order_eph`. */
export async function orderEph(
  domain: Fr,
  orderSeed: Fr,
  orderNullifier: Fr,
  ctr: number,
): Promise<Fr> {
  if (!Number.isInteger(ctr) || ctr < 0 || ctr >= ORDER_CTR_RANGE)
    throw new OrderError("TERMS_RANGE", `order counter must be a u8: ${ctr}`);
  return Poseidon.hash([
    domain,
    orderSeed,
    orderNullifier,
    new Fr(BigInt(ctr)),
  ]);
}

/** A candidate the circuit's mint accepts: a non-zero scalar below the subgroup order with an even-y public key. */
export function acceptedOrderEph(eph: Fr): boolean {
  const s = eph.toBigInt();
  return s !== 0n && s < BJJ_SUBGROUP_ORDER && isEvenY(publicKey(eph));
}

export interface OrderEph {
  ctr: number;
  eph: Fr;
  ephPub: Point<bigint>;
}

/** The lowest accepted counter: what an honest taker uses. */
export async function firstOrderEph(
  domain: Fr,
  orderSeed: Fr,
  orderNullifier: Fr,
): Promise<OrderEph> {
  for (let ctr = 0; ctr < ORDER_CTR_RANGE; ctr++) {
    const eph = await orderEph(domain, orderSeed, orderNullifier, ctr);
    if (acceptedOrderEph(eph)) return { ctr, eph, ephPub: publicKey(eph) };
  }
  throw new OrderError(
    "NO_ACCEPTED_COUNTER",
    `no accepted counter in [0, ${ORDER_CTR_RANGE}) for order nullifier ${orderNullifier.toString()}; ` +
      "the order version cannot be filled and the maker must re-post it",
  );
}

/** ceil(fill * priceNum / priceDen): the payment rounds toward the maker. */
export function fillPayment(fill: bigint, t: OrderTerms): bigint {
  assertTerms(t);
  return (fill * t.priceNum + t.priceDen - 1n) / t.priceDen;
}

export interface OrderOutput {
  note: Note;
  ctr: number;
  eph: Fr;
  ephPub: Point<bigint>;
  leaf: Fr;
  ciphertext: Fr[];
}

export interface FillPlan {
  orderNullifier: Fr;
  pay: bigint;
  remaining: bigint;
  payback: OrderOutput;
  remainder: OrderOutput;
}

function transmitted(note: Note): Fr[] {
  return [
    note.noteVersion,
    note.assetId,
    note.noteType,
    note.conditionsHash,
    new Fr(note.value),
    note.owner,
    note.parents,
  ];
}

async function mintOrderOutput(
  fields: Omit<Note, "psi">,
  derived: OrderEph,
  compliancePk: Point<bigint>,
): Promise<OrderOutput> {
  const cek = deriveCek(derived.eph, compliancePk);
  const note: Note = { ...fields, psi: await computePsi(cek) };
  return {
    note,
    ctr: derived.ctr,
    eph: derived.eph,
    ephPub: derived.ephPub,
    leaf: await leaf(note),
    ciphertext: await demEncrypt(cek, transmitted(note)),
  };
}

async function assertOrderOpens(order: Note, terms: OrderTerms): Promise<void> {
  if (order.noteType.toBigInt() !== NOTE_TYPE_CONDITIONAL)
    throw new OrderError(
      "NOT_AN_ORDER",
      `order note type is ${order.noteType.toBigInt()}, expected CONDITIONAL (2)`,
    );
  const expected = await orderTermsHash(terms);
  if (!order.conditionsHash.equals(expected))
    throw new OrderError(
      "TERMS_MISMATCH",
      `terms hash ${expected.toString()} does not open order conditions ${order.conditionsHash.toString()}`,
    );
}

/** The maker-side outputs of filling `fill` from the order at `orderIndex`, as the circuit mints them. */
export async function planFill(
  order: Note,
  orderIndex: number,
  terms: OrderTerms,
  fill: bigint,
  compliancePk: Point<bigint>,
): Promise<FillPlan> {
  await assertOrderOpens(order, terms);
  if (fill <= 0n) throw new OrderError("FILL_ZERO", "fill must be non-zero");
  if (fill > order.value)
    throw new OrderError(
      "OVERFILL",
      `fill ${fill} exceeds the order's ${order.value}`,
    );
  const remaining = order.value - fill;
  if (remaining !== 0n && fill < terms.minFill)
    throw new OrderError(
      "BELOW_MINIMUM",
      `partial fill ${fill} is below the order minimum ${terms.minFill}`,
    );

  const orderNullifier = await computeNullifier(
    order.psi,
    new Fr(BigInt(orderIndex)),
  );
  const parents = packParents([{ leafIndex: orderIndex }, { leafIndex: 0 }]);
  const pay = fillPayment(fill, terms);
  const payback = await mintOrderOutput(
    {
      noteVersion: NOTE_VERSION,
      assetId: terms.buyAsset,
      noteType: new Fr(NOTE_TYPE_STANDARD),
      conditionsHash: Fr.ZERO,
      value: pay,
      owner: terms.paybackOwner,
      parents,
    },
    await firstOrderEph(PAYBACK_EPH_DOMAIN, terms.orderSeed, orderNullifier),
    compliancePk,
  );
  const remainder = await mintOrderOutput(
    {
      noteVersion: NOTE_VERSION,
      assetId: order.assetId,
      noteType: new Fr(NOTE_TYPE_CONDITIONAL),
      conditionsHash: order.conditionsHash,
      value: remaining,
      owner: order.owner,
      parents,
    },
    await firstOrderEph(REMAINDER_EPH_DOMAIN, terms.orderSeed, orderNullifier),
    compliancePk,
  );
  return { orderNullifier, pay, remaining, payback, remainder };
}

export interface ObservedOutput {
  leaf: Fr;
  ephX: Fr;
  ciphertext: Fr[];
}

async function recoverOne(
  domain: Fr,
  terms: OrderTerms,
  orderNullifier: Fr,
  observed: ObservedOutput,
  compliancePk: Point<bigint>,
  label: string,
): Promise<OrderOutput> {
  for (let ctr = 0; ctr < ORDER_CTR_RANGE; ctr++) {
    const eph = await orderEph(domain, terms.orderSeed, orderNullifier, ctr);
    if (!acceptedOrderEph(eph)) continue;
    const ephPub = publicKey(eph);
    if (ephPub[0] !== observed.ephX.toBigInt()) continue;
    const cek = deriveCek(eph, compliancePk);
    const [
      noteVersion,
      assetId,
      noteType,
      conditionsHash,
      value,
      owner,
      parents,
    ] = await demDecrypt(cek, observed.ciphertext);
    const note: Note = {
      noteVersion,
      assetId,
      noteType,
      conditionsHash,
      value: value.toBigInt(),
      owner,
      psi: await computePsi(cek),
      parents,
    };
    const recomputed = await leaf(note);
    if (!recomputed.equals(observed.leaf))
      throw new OrderError(
        "OUTPUT_NOT_FOUND",
        `${label}: decrypted note hashes to ${recomputed.toString()}, not the observed leaf ${observed.leaf.toString()}`,
      );
    return {
      note,
      ctr,
      eph,
      ephPub,
      leaf: recomputed,
      ciphertext: observed.ciphertext,
    };
  }
  throw new OrderError(
    "OUTPUT_NOT_FOUND",
    `${label}: no accepted counter in [0, ${ORDER_CTR_RANGE}) reproduces ephemeral x ${observed.ephX.toString()} ` +
      `for order nullifier ${orderNullifier.toString()}`,
  );
}

/**
 * The offline maker's (and the order book's) recovery of a settled fill from chain data: the order nullifier from
 * `NullifierSpent` and the payback and remainder outputs from the fill's first two `NewNote` events.
 */
export async function recoverFill(
  terms: OrderTerms,
  orderNullifier: Fr,
  payback: ObservedOutput,
  remainder: ObservedOutput,
  compliancePk: Point<bigint>,
): Promise<{ payback: OrderOutput; remainder: OrderOutput }> {
  return {
    payback: await recoverOne(
      PAYBACK_EPH_DOMAIN,
      terms,
      orderNullifier,
      payback,
      compliancePk,
      "payback",
    ),
    remainder: await recoverOne(
      REMAINDER_EPH_DOMAIN,
      terms,
      orderNullifier,
      remainder,
      compliancePk,
      "remainder",
    ),
  };
}

export interface TakerFill {
  noteIn: Note;
  spendScalar: Fr;
  index: number;
  path: Fr[];
  owner: Fr;
  receivedEph: Fr;
  changeEph: Fr;
}

export interface FillRequest {
  compliancePk: Point<bigint>;
  timestamp: bigint;
  root: Fr;
  order: Note;
  orderIndex: number;
  orderPath: Fr[];
  terms: OrderTerms;
  fill: bigint;
  taker: TakerFill;
}

/** A Noir `Note` struct argument, field names as the circuit spells them. */
export interface NoteInput {
  note_version: string;
  asset_id: string;
  note_type: string;
  conditions_hash: string;
  value: string;
  owner: string;
  psi: string;
  parents: string;
}

/** The `order_fill` main() arguments, named as the circuit names them. */
export interface OrderFillInputs {
  compliance_pubkey_x: string;
  compliance_pubkey_y: string;
  current_timestamp: string;
  order: NoteInput;
  terms: {
    buy_asset: string;
    price_num: string;
    price_den: string;
    min_fill: string;
    expiry: string;
    payback_owner: string;
    order_seed: string;
  };
  order_index: string;
  order_path: string[];
  fill_amount: string;
  payback_psi: string;
  payback_ctr: string;
  remainder_psi: string;
  remainder_ctr: string;
  taker_note_in: NoteInput;
  taker_spend_scalar: string;
  taker_index: string;
  taker_path: string[];
  taker_received: NoteInput;
  taker_received_eph: string;
  taker_change: NoteInput;
  taker_change_eph: string;
}

export interface FillWitness {
  inputs: OrderFillInputs;
  /** The 42-word settlement vector: C.x, C.y, ts, order nf, taker nf, root, then payback, remainder, received, change. */
  publicInputs: Fr[];
  plan: FillPlan;
  received: OrderOutput;
  change: OrderOutput;
}

function noteInput(n: Note): NoteInput {
  return {
    note_version: n.noteVersion.toString(),
    asset_id: n.assetId.toString(),
    note_type: n.noteType.toString(),
    conditions_hash: n.conditionsHash.toString(),
    value: n.value.toString(),
    owner: n.owner.toString(),
    psi: n.psi.toString(),
    parents: n.parents.toString(),
  };
}

async function mintTakerOutput(
  fields: Omit<Note, "psi">,
  eph: Fr,
  compliancePk: Point<bigint>,
): Promise<OrderOutput> {
  if (!acceptedOrderEph(eph))
    throw new OrderError(
      "TERMS_RANGE",
      "taker ephemeral must be a subgroup scalar with an even-y public key",
    );
  return mintOrderOutput(
    fields,
    { ctr: 0, eph, ephPub: publicKey(eph) },
    compliancePk,
  );
}

/** The taker's full witness and the settlement vector the proof will carry. */
export async function buildFillWitness(r: FillRequest): Promise<FillWitness> {
  const plan = await planFill(
    r.order,
    r.orderIndex,
    r.terms,
    r.fill,
    r.compliancePk,
  );
  const t = r.taker;
  if (!t.noteIn.assetId.equals(r.terms.buyAsset))
    throw new OrderError(
      "TERMS_MISMATCH",
      "the taker's input note must hold the order's buy asset",
    );
  if (t.noteIn.value < plan.pay)
    throw new OrderError(
      "OVERFILL",
      `taker input ${t.noteIn.value} cannot cover the payment ${plan.pay}`,
    );
  const parents = packParents([{ leafIndex: t.index }, { leafIndex: 0 }]);
  const standard = {
    noteVersion: NOTE_VERSION,
    noteType: new Fr(NOTE_TYPE_STANDARD),
    conditionsHash: Fr.ZERO,
    owner: t.owner,
    parents,
  };
  const received = await mintTakerOutput(
    { ...standard, assetId: r.order.assetId, value: r.fill },
    t.receivedEph,
    r.compliancePk,
  );
  const change = await mintTakerOutput(
    {
      ...standard,
      assetId: r.terms.buyAsset,
      value: t.noteIn.value - plan.pay,
    },
    t.changeEph,
    r.compliancePk,
  );
  const takerNullifier = await computeNullifier(
    t.noteIn.psi,
    new Fr(BigInt(t.index)),
  );
  const outputs = [plan.payback, plan.remainder, received, change].flatMap(
    (o) => [o.leaf, new Fr(o.ephPub[0]), ...o.ciphertext],
  );
  const publicInputs = [
    new Fr(r.compliancePk[0]),
    new Fr(r.compliancePk[1]),
    new Fr(r.timestamp),
    plan.orderNullifier,
    takerNullifier,
    r.root,
    ...outputs,
  ];
  const inputs: OrderFillInputs = {
    compliance_pubkey_x: new Fr(r.compliancePk[0]).toString(),
    compliance_pubkey_y: new Fr(r.compliancePk[1]).toString(),
    current_timestamp: r.timestamp.toString(),
    order: noteInput(r.order),
    terms: {
      buy_asset: r.terms.buyAsset.toString(),
      price_num: r.terms.priceNum.toString(),
      price_den: r.terms.priceDen.toString(),
      min_fill: r.terms.minFill.toString(),
      expiry: r.terms.expiry.toString(),
      payback_owner: r.terms.paybackOwner.toString(),
      order_seed: r.terms.orderSeed.toString(),
    },
    order_index: r.orderIndex.toString(),
    order_path: r.orderPath.map((f) => f.toString()),
    fill_amount: r.fill.toString(),
    payback_psi: plan.payback.note.psi.toString(),
    payback_ctr: plan.payback.ctr.toString(),
    remainder_psi: plan.remainder.note.psi.toString(),
    remainder_ctr: plan.remainder.ctr.toString(),
    taker_note_in: noteInput(t.noteIn),
    taker_spend_scalar: t.spendScalar.toString(),
    taker_index: t.index.toString(),
    taker_path: t.path.map((f) => f.toString()),
    taker_received: noteInput(received.note),
    taker_received_eph: t.receivedEph.toString(),
    taker_change: noteInput(change.note),
    taker_change_eph: t.changeEph.toString(),
  };
  return { inputs, publicInputs, plan, received, change };
}
