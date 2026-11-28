// Signed payment requests. Not exported from any barrel.
// The issuer signs with a long-lived identity key the payer already trusts (FROST 1-of-1 on the production
// BabyJubJub ciphersuite, RFC 9591), so a rewritten link fails verification. Each request carries a FRESH
// receive address, so its discovery tag is single use and no request id has to travel on chain.

import { inCurve } from "@zk-kit/baby-jubjub";
import type { HisokaAddress } from "../address.js";
import { bjjCiphersuite, encodeMessage } from "../frost/ciphersuites/bjj.js";
import {
  bindingFactors,
  commit,
  coordinatorAggregate,
  groupCommitment,
  signShare,
  verify,
  type Signature,
} from "../frost/frost.js";
import { assertBjjSubgroupPoint, isEvenY, pubkeyOwner } from "../note/keys.js";
import { NOTE_TYPE_STANDARD } from "../note/note.js";
import { BASE8, SUBORDER, scalarMul, type Point } from "../tss/bjj.js";
import { poseidon2 } from "../tss/hashToScalar.js";

/** keccak256("hisoka.payreq.v1") % BN254_Fr. */
export const PAYREQ_DOMAIN =
  0x1eee43b98f352158f779b749e9849934c577f49b277f4698a9d8615959777a8bn;
export const PAYMENT_REQUEST_VERSION = 1n;

const BN254_FR =
  21888242871839275222246405745257275088548364400416034343698204186575808495617n;
const AMOUNT_FIXED = 1n;
const AMOUNT_OPEN = 2n;
const REQUEST_ID_BYTES = 31;
const SIGNER_ID = 1n;
const TWO_POW_64 = 1n << 64n;
const TWO_POW_128 = 1n << 128n;
const TWO_POW_160 = 1n << 160n;

/** `open` is the dynamic mode: the payer picks the amount inside the signed bounds. */
export type AmountTerms =
  | { mode: "fixed"; value: bigint }
  | { mode: "open"; min: bigint; max: bigint };

export interface PaymentRequestBody {
  version: bigint;
  chainId: bigint;
  pool: bigint;
  requestId: bigint;
  receive: HisokaAddress;
  assetId: bigint;
  amount: AmountTerms;
  expiry: bigint;
  memoHash: bigint;
}

export interface SignedPaymentRequest {
  body: PaymentRequestBody;
  issuer: Point;
  signature: Signature<Point>;
}

export interface VerifyContext {
  trustedIssuer: Point;
  chainId: bigint;
  pool: bigint;
  now: bigint;
}

export interface PaymentInstruction {
  to: HisokaAddress;
  assetId: bigint;
  value: bigint;
  requestId: bigint;
}

/**
 * A note the payee's wallet found on the request's receive address, with its decrypted type, rule hash and owner.
 * `receivedAt` is its block time.
 */
export interface Receipt {
  leafIndex: bigint;
  assetId: bigint;
  value: bigint;
  noteType: bigint;
  conditionsHash: bigint;
  owner: bigint;
  receivedAt: bigint;
}

export type ReceiptRejection =
  | "NOT_PLAIN_NOTE"
  | "FOREIGN_OWNER"
  | "ZERO_VALUE"
  | "ASSET_MISMATCH"
  | "AMOUNT_OUT_OF_TERMS"
  | "LATE";

/**
 * `fixed`: `payments` holds at most the earliest qualifying note; later qualifying notes are `duplicates`.
 * `open`: any payer may pay inside the bounds, so every qualifying note is a payment and `total` is their sum.
 */
export interface MatchReport {
  status: "paid" | "unpaid";
  payments: Receipt[];
  total: bigint;
  duplicates: Receipt[];
  rejected: { receipt: Receipt; reason: ReceiptRejection }[];
}

/**
 * Payer-side single use. `markPaid` is test-and-set: it returns false when the key was already marked.
 * `release` undoes a mark whose transaction never landed.
 */
export interface PaidRequestLedger {
  markPaid(key: string): Promise<boolean>;
  release(key: string): Promise<void>;
}

export class InMemoryPaidRequestLedger implements PaidRequestLedger {
  readonly #paid = new Set<string>();
  async markPaid(key: string): Promise<boolean> {
    if (this.#paid.has(key)) return false;
    this.#paid.add(key);
    return true;
  }
  async release(key: string): Promise<void> {
    this.#paid.delete(key);
  }
}

export class PaymentRequestError extends Error {
  constructor(
    readonly reason:
      | "INVALID_TERMS"
      | "INVALID_KEY"
      | "BAD_SIGNATURE"
      | "UNTRUSTED_ISSUER"
      | "WRONG_CHAIN"
      | "WRONG_POOL"
      | "EXPIRED"
      | "AMOUNT_OUT_OF_TERMS"
      | "ALREADY_PAID"
      | "INVALID_RECEIPTS",
    message: string,
  ) {
    super(message);
    this.name = "PaymentRequestError";
  }
}

function messageOf(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

function inRange(
  name: string,
  value: bigint,
  min: bigint,
  maxExclusive: bigint,
): void {
  if (value < min || value >= maxExclusive) {
    throw new PaymentRequestError(
      "INVALID_TERMS",
      `${name} out of range (${min} <= x < ${maxExclusive}): ${value}`,
    );
  }
}

function assertValidBody(body: PaymentRequestBody): void {
  if (body.version !== PAYMENT_REQUEST_VERSION) {
    throw new PaymentRequestError(
      "INVALID_TERMS",
      `unsupported payment request version ${body.version} (expected ${PAYMENT_REQUEST_VERSION})`,
    );
  }
  inRange("chainId", body.chainId, 1n, TWO_POW_64);
  inRange("pool", body.pool, 1n, TWO_POW_160);
  inRange("requestId", body.requestId, 1n, 1n << BigInt(REQUEST_ID_BYTES * 8));
  inRange("receive index", body.receive.index, 0n, TWO_POW_64);
  try {
    assertBjjSubgroupPoint(body.receive.inPub, "receive address point");
  } catch (e) {
    throw new PaymentRequestError("INVALID_TERMS", messageOf(e));
  }
  if (!isEvenY(body.receive.inPub)) {
    throw new PaymentRequestError(
      "INVALID_TERMS",
      "receive address point has an odd y: its discovery tag would alias another point",
    );
  }
  inRange("assetId", body.assetId, 1n, TWO_POW_160);
  // A zero lower bound is what lets a zero-value note pass as payment (the dust phantom).
  if (body.amount.mode === "fixed") {
    inRange("fixed amount", body.amount.value, 1n, TWO_POW_128);
  } else {
    inRange("open amount min", body.amount.min, 1n, TWO_POW_128);
    inRange("open amount max", body.amount.max, body.amount.min, TWO_POW_128);
  }
  inRange("expiry", body.expiry, 1n, TWO_POW_64);
  inRange("memoHash", body.memoHash, 0n, BN254_FR);
}

function amountWords(amount: AmountTerms): [bigint, bigint, bigint] {
  return amount.mode === "fixed"
    ? [AMOUNT_FIXED, amount.value, amount.value]
    : [AMOUNT_OPEN, amount.min, amount.max];
}

/** The signed message: Poseidon2 over every field, domain first. */
export async function paymentRequestDigest(
  body: PaymentRequestBody,
): Promise<bigint> {
  assertValidBody(body);
  return poseidon2([
    PAYREQ_DOMAIN,
    body.version,
    body.chainId,
    body.pool,
    body.requestId,
    body.receive.inPub[0],
    body.receive.inPub[1],
    body.receive.index,
    body.assetId,
    ...amountWords(body.amount),
    body.expiry,
    body.memoHash,
  ]);
}

function randomBytes(n: number): Uint8Array {
  const out = new Uint8Array(n);
  globalThis.crypto.getRandomValues(out);
  return out;
}

function bytesToBigint(bytes: Uint8Array): bigint {
  let v = 0n;
  for (const b of bytes) v = (v << 8n) | BigInt(b);
  return v;
}

/** `receive` MUST be an address index never handed out before, so the request's tag stays single use. */
export function createPaymentRequest(
  terms: Omit<PaymentRequestBody, "version" | "requestId">,
  now: bigint,
): PaymentRequestBody {
  const requestId = bytesToBigint(randomBytes(REQUEST_ID_BYTES));
  if (requestId === 0n) {
    throw new PaymentRequestError(
      "INVALID_TERMS",
      "CSPRNG returned an all-zero request id; refusing to issue it",
    );
  }
  const body: PaymentRequestBody = {
    ...terms,
    version: PAYMENT_REQUEST_VERSION,
    requestId,
  };
  assertValidBody(body);
  if (body.expiry <= now) {
    throw new PaymentRequestError(
      "INVALID_TERMS",
      `request expiry ${body.expiry} is not after now (${now})`,
    );
  }
  return body;
}

export function identityPublicKey(identitySecret: bigint): Point {
  if (identitySecret <= 0n || identitySecret >= SUBORDER) {
    throw new PaymentRequestError(
      "INVALID_KEY",
      "identity secret must be a non-zero BabyJubJub subgroup scalar",
    );
  }
  return scalarMul(identitySecret, BASE8);
}

/** Nonce entropy is always fresh CSPRNG output: a nonce repeated across two messages reveals the identity key. */
export async function signPaymentRequest(
  body: PaymentRequestBody,
  identitySecret: bigint,
): Promise<SignedPaymentRequest> {
  const issuer = identityPublicKey(identitySecret);
  const msg = encodeMessage(await paymentRequestDigest(body));
  const cs = bjjCiphersuite;
  const { nonces, commitment } = await commit(
    cs,
    SIGNER_ID,
    identitySecret,
    randomBytes(32),
    randomBytes(32),
  );
  const rhos = await bindingFactors(cs, issuer, msg, [commitment]);
  const R = groupCommitment(cs, [commitment], rhos);
  const z = await signShare(
    cs,
    SIGNER_ID,
    nonces,
    identitySecret,
    issuer,
    msg,
    [commitment],
  );
  const signature = await coordinatorAggregate(
    cs,
    R,
    issuer,
    msg,
    [commitment],
    [{ id: SIGNER_ID, z, publicShare: issuer }],
    1,
  );
  return { body, issuer, signature };
}

/** Throws a PaymentRequestError naming the first failed check; returns the body only when every check holds. */
export async function verifyPaymentRequest(
  signed: SignedPaymentRequest,
  ctx: VerifyContext,
): Promise<PaymentRequestBody> {
  const { body, issuer, signature } = signed;
  assertValidBody(body);
  try {
    assertBjjSubgroupPoint(ctx.trustedIssuer, "trusted issuer key");
  } catch (e) {
    throw new PaymentRequestError("INVALID_KEY", messageOf(e));
  }
  if (
    issuer[0] !== ctx.trustedIssuer[0] ||
    issuer[1] !== ctx.trustedIssuer[1]
  ) {
    throw new PaymentRequestError(
      "UNTRUSTED_ISSUER",
      "request is signed by a key other than the payee identity the payer trusts (rewritten link?)",
    );
  }
  // Canonical z and an on-curve R (RFC 9591 element and scalar deserialisation), so a signature has one encoding.
  if (signature.z < 0n || signature.z >= SUBORDER || !inCurve(signature.R)) {
    throw new PaymentRequestError(
      "BAD_SIGNATURE",
      "signature is not canonical (z >= subgroup order or R off curve)",
    );
  }
  const msg = encodeMessage(await paymentRequestDigest(body));
  if (!(await verify(bjjCiphersuite, ctx.trustedIssuer, msg, signature))) {
    throw new PaymentRequestError(
      "BAD_SIGNATURE",
      "signature does not verify over this request body under the trusted issuer key",
    );
  }
  if (body.chainId !== ctx.chainId) {
    throw new PaymentRequestError(
      "WRONG_CHAIN",
      `request is for chain ${body.chainId}, wallet is on ${ctx.chainId}`,
    );
  }
  if (body.pool !== ctx.pool) {
    throw new PaymentRequestError(
      "WRONG_POOL",
      `request names pool 0x${body.pool.toString(16)}, wallet uses 0x${ctx.pool.toString(16)}`,
    );
  }
  if (ctx.now >= body.expiry) {
    throw new PaymentRequestError(
      "EXPIRED",
      `request expired at ${body.expiry}, now is ${ctx.now}`,
    );
  }
  return body;
}

function ledgerKey(issuer: Point, requestId: bigint): string {
  return `${issuer[0].toString(16)}:${issuer[1].toString(16)}:${requestId.toString(16)}`;
}

function withinTerms(amount: AmountTerms, value: bigint): boolean {
  return amount.mode === "fixed"
    ? value === amount.value
    : value >= amount.min && value <= amount.max;
}

/** Verifies, fixes the amount, and consumes the request in the payer's ledger. `value` is required in open mode. */
export async function authorizePayment(
  signed: SignedPaymentRequest,
  ctx: VerifyContext,
  ledger: PaidRequestLedger,
  value?: bigint,
): Promise<PaymentInstruction> {
  const body = await verifyPaymentRequest(signed, ctx);
  const chosen =
    body.amount.mode === "fixed" ? (value ?? body.amount.value) : value;
  if (chosen === undefined || !withinTerms(body.amount, chosen)) {
    throw new PaymentRequestError(
      "AMOUNT_OUT_OF_TERMS",
      `amount ${chosen ?? "(none)"} is outside the signed terms`,
    );
  }
  if (!(await ledger.markPaid(ledgerKey(signed.issuer, body.requestId)))) {
    throw new PaymentRequestError(
      "ALREADY_PAID",
      `request 0x${body.requestId.toString(16)} from this issuer was already paid from this wallet`,
    );
  }
  return {
    to: body.receive,
    assetId: body.assetId,
    value: chosen,
    requestId: body.requestId,
  };
}

/** Undo `authorizePayment` in the payer's ledger when the payment transaction failed or was never sent. */
export async function releasePayment(
  signed: SignedPaymentRequest,
  ledger: PaidRequestLedger,
): Promise<void> {
  await ledger.release(ledgerKey(signed.issuer, signed.body.requestId));
}

// A typed or ruled note (conditional, multisig) may carry a branch the payer keeps, so only a plain note owned by
// the receive key settles a request.
function rejection(
  body: PaymentRequestBody,
  receiveOwner: bigint,
  r: Receipt,
  graceSeconds: bigint,
): ReceiptRejection | null {
  if (r.noteType !== NOTE_TYPE_STANDARD || r.conditionsHash !== 0n)
    return "NOT_PLAIN_NOTE";
  if (r.owner !== receiveOwner) return "FOREIGN_OWNER";
  if (r.value === 0n) return "ZERO_VALUE";
  if (r.assetId !== body.assetId) return "ASSET_MISMATCH";
  if (!withinTerms(body.amount, r.value)) return "AMOUNT_OUT_OF_TERMS";
  if (r.receivedAt > body.expiry + graceSeconds) return "LATE";
  return null;
}

/**
 * Payee side. Every receipt lands in exactly one of payments, duplicates or rejected, so no receipt can hide
 * another; only a plain note to the receive key that meets the signed terms can mark the request paid.
 */
export async function matchPayments(
  body: PaymentRequestBody,
  receipts: readonly Receipt[],
  graceSeconds: bigint,
): Promise<MatchReport> {
  if (graceSeconds < 0n) {
    throw new PaymentRequestError(
      "INVALID_RECEIPTS",
      `grace window must be non-negative, got ${graceSeconds}`,
    );
  }
  const seen = new Set<bigint>();
  for (const r of receipts) {
    if (seen.has(r.leafIndex)) {
      throw new PaymentRequestError(
        "INVALID_RECEIPTS",
        `leaf ${r.leafIndex} listed twice: a leaf is received once`,
      );
    }
    seen.add(r.leafIndex);
  }
  const ordered = [...receipts].sort((a, b) =>
    a.leafIndex < b.leafIndex ? -1 : a.leafIndex > b.leafIndex ? 1 : 0,
  );
  const receiveOwner = (await pubkeyOwner(body.receive.inPub)).toBigInt();
  const payments: Receipt[] = [];
  const duplicates: Receipt[] = [];
  const rejected: MatchReport["rejected"] = [];
  for (const r of ordered) {
    const reason = rejection(body, receiveOwner, r, graceSeconds);
    if (reason !== null) rejected.push({ receipt: r, reason });
    else if (body.amount.mode === "open" || payments.length === 0)
      payments.push(r);
    else duplicates.push(r);
  }
  return {
    status: payments.length === 0 ? "unpaid" : "paid",
    payments,
    total: payments.reduce((sum, r) => sum + r.value, 0n),
    duplicates,
    rejected,
  };
}
