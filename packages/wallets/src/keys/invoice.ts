import { getAddress } from "ethers";
import {
  type AffinePoint,
  FR_MODULUS,
  GrumpkinError,
  schnorrVerify,
} from "../note/grumpkin.js";
import {
  indexOf,
  type IssuedAddress,
  newRequestId,
  type SpendingKey,
} from "./account.js";
import {
  AddressDecodeError,
  ADDRESS_PREFIX,
  addressOwner,
  compressPoint,
  decodeAddress,
  decompressPoint,
  encodeAddress,
  type PaymentAddress,
} from "./address.js";
import { Bech32mError, decodeBech32m, encodeBech32m } from "./bech32m.js";
import { kdf, KEY_LABELS } from "./labels.js";

/**
 * An invoice: a payee asks a private payer for at least `value` of `assetId` at one of its addresses, under a request
 * id and an expiry, signed with that address's `AK_d` by the spending key alone (no viewing tier can issue one). The
 * signature covers the address's owner and `V_d.x`, so a rewritten string that swaps the handle, `NK_d.x` or the view
 * key no longer verifies. The payer puts the id in memo word 0; the payee counts the invoice paid only for a payment
 * to that address, in that asset, of at least the amount, carrying the id and landed before the expiry, so a smaller
 * payment that carries the id never marks it paid.
 */
export interface Invoice {
  readonly address: PaymentAddress;
  readonly assetId: bigint;
  readonly value: bigint;
  readonly id: bigint;
  readonly expiry: bigint;
}

export interface SignedInvoice {
  readonly invoice: Invoice;
  readonly R: AffinePoint;
  readonly z: bigint;
}

export const INVOICE_PREFIX = "hisoinv";
export const INVOICE_VERSION = 1;

export type InvoiceFailure =
  | "PREFIX"
  | "ENCODING"
  | "VERSION"
  | "LENGTH"
  | "NON_CANONICAL"
  | "POINT"
  | "ADDRESS"
  | "WRONG_CHAIN"
  | "WRONG_POOL"
  | "EXPIRED"
  | "SIGNATURE";

export class InvoiceError extends Error {
  constructor(
    readonly reason: InvoiceFailure,
    message: string,
  ) {
    super(`invoice: ${message}`);
    this.name = "InvoiceError";
  }
}

const TWO_POW_64 = 1n << 64n;
const TWO_POW_128 = 1n << 128n;
const TWO_POW_232 = 1n << 232n;
const FIELD_BYTES = 32;
const VALUE_BYTES = 16;
const EXPIRY_BYTES = 8;
// version, asset id, value, id, expiry, R, z; the payee's address payload follows.
const TERMS_BYTES =
  1 +
  FIELD_BYTES +
  VALUE_BYTES +
  FIELD_BYTES +
  EXPIRY_BYTES +
  FIELD_BYTES +
  FIELD_BYTES;

function inRange(name: string, v: bigint, low: bigint, high: bigint): bigint {
  if (v < low || v >= high)
    throw new InvoiceError(
      "NON_CANONICAL",
      `${name} ${v} is outside [${low}, ${high})`,
    );
  return v;
}

/** `H_INVOICE([chain_id, owner, V_d.x, address expiry or 0, asset_id, value, expiry, id, pool])` under its own tag. */
export async function invoiceMessage(inv: Invoice): Promise<bigint> {
  return kdf(KEY_LABELS.INVOICE, [
    inv.address.chainId,
    await addressOwner(inv.address),
    inv.address.viewX,
    inv.address.expiry ?? 0n,
    inRange("asset id", inv.assetId, 1n, TWO_POW_232),
    inRange("value", inv.value, 1n, TWO_POW_128),
    inRange("expiry", inv.expiry, 1n, TWO_POW_64),
    inRange("invoice id", inv.id, 1n, FR_MODULUS),
    BigInt(getAddress(inv.address.pool)),
  ]);
}

/** Signs an invoice for an address this spending key issued, under an invoice id the signer draws. */
export async function signInvoice(
  spending: SpendingKey,
  issued: IssuedAddress,
  terms: Omit<Invoice, "address" | "id">,
): Promise<SignedInvoice> {
  const invoice: Invoice = {
    address: issued.address,
    ...terms,
    id: newRequestId(),
  };
  const signature = await spending.sign(await invoiceMessage(invoice), {
    at: indexOf(issued),
  });
  if (
    signature.AK.x !== issued.address.authority.x ||
    signature.AK.y !== issued.address.authority.y
  )
    throw new InvoiceError(
      "SIGNATURE",
      `address ${issued.d} was not issued by this spending key`,
    );
  return { invoice, R: signature.R, z: signature.z };
}

/** What a payer checks before paying an invoice on `pool`: this pool's chain and this pool, neither the invoice nor
 *  its address expired, and the address's authority key signed exactly these terms. */
export async function verifyInvoice(
  signed: SignedInvoice,
  chainId: bigint,
  pool: string,
  now: bigint,
): Promise<void> {
  const { invoice } = signed;
  if (invoice.address.chainId !== chainId)
    throw new InvoiceError(
      "WRONG_CHAIN",
      `invoice ${invoice.id} is for chain ${invoice.address.chainId}, the pool is on chain ${chainId}`,
    );
  if (BigInt(invoice.address.pool) !== BigInt(getAddress(pool)))
    throw new InvoiceError(
      "WRONG_POOL",
      `invoice ${invoice.id} is for pool ${invoice.address.pool}, the payment is on pool ${getAddress(pool)}`,
    );
  if (now >= invoice.expiry)
    throw new InvoiceError(
      "EXPIRED",
      `invoice ${invoice.id} expired at ${invoice.expiry} (now ${now})`,
    );
  if (invoice.address.expiry !== null && now >= invoice.address.expiry)
    throw new InvoiceError(
      "EXPIRED",
      `the address of invoice ${invoice.id} expired at ${invoice.address.expiry} (now ${now})`,
    );
  const valid = await schnorrVerify(
    invoice.address.authority,
    { r: signed.R, z: signed.z },
    await invoiceMessage(invoice),
  );
  if (!valid)
    throw new InvoiceError(
      "SIGNATURE",
      `invoice ${invoice.id} is not signed by its address's authority key; do not pay it`,
    );
}

/** The memo a payer sends with an invoice's payment: the invoice id in word 0, the payer's own word in word 1. */
export function invoiceMemo(invoice: Invoice, note = 0n): [bigint, bigint] {
  if (note < 0n || note >= FR_MODULUS)
    throw new InvoiceError(
      "NON_CANONICAL",
      "memo word 1 must be a field element",
    );
  return [invoice.id, note];
}

/** A payment the payee received, with the block time it landed at. */
export interface InvoicePayment {
  readonly owner: bigint;
  readonly assetId: bigint;
  readonly value: bigint;
  readonly memo: readonly [bigint, bigint];
  readonly landedAt: bigint;
}

export type InvoiceMatch =
  | "PAID"
  | "OTHER_ID"
  | "OTHER_ADDRESS"
  | "OTHER_ASSET"
  | "SHORT"
  | "LATE";

/** Whether `payment` pays `invoice`; anything other than "PAID" leaves the invoice open. */
export async function matchInvoice(
  invoice: Invoice,
  payment: InvoicePayment,
): Promise<InvoiceMatch> {
  if (payment.memo[0] !== invoice.id) return "OTHER_ID";
  if (payment.owner !== (await addressOwner(invoice.address)))
    return "OTHER_ADDRESS";
  if (payment.assetId !== invoice.assetId) return "OTHER_ASSET";
  if (payment.value < invoice.value) return "SHORT";
  if (payment.landedAt >= invoice.expiry) return "LATE";
  return "PAID";
}

function be(value: bigint, bytes: number): Uint8Array {
  const out = new Uint8Array(bytes);
  let v = value;
  for (let i = bytes - 1; i >= 0; i--) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

function readBe(bytes: Uint8Array): bigint {
  let v = 0n;
  for (const b of bytes) v = (v << 8n) | BigInt(b);
  return v;
}

/**
 * `hisoinv1...`: bech32m over `version (1) || asset_id (32) || value (16) || id (32) || expiry (8) || R (32, y parity
 * in the top bit) || z (32) || the payee's address payload`, the address part exactly as its `hiso1` string carries it.
 */
export async function encodeInvoice(signed: SignedInvoice): Promise<string> {
  const { invoice } = signed;
  await invoiceMessage(invoice);
  if (signed.z <= 0n || signed.z >= FR_MODULUS)
    throw new InvoiceError("NON_CANONICAL", "signature z must be in (0, p)");
  const address = decodeBech32m(await encodeAddress(invoice.address)).payload;
  const parts = [
    Uint8Array.of(INVOICE_VERSION),
    be(invoice.assetId, FIELD_BYTES),
    be(invoice.value, VALUE_BYTES),
    be(invoice.id, FIELD_BYTES),
    be(invoice.expiry, EXPIRY_BYTES),
    compressPoint(signed.R, "invoice signature R"),
    be(signed.z, FIELD_BYTES),
    address,
  ];
  const payload = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) {
    payload.set(p, at);
    at += p.length;
  }
  return encodeBech32m(INVOICE_PREFIX, payload);
}

/** Decodes the exact string `encodeInvoice` writes, with every field in range and the address as its codec reads it.
 *  It does not check the signature: call `verifyInvoice` before paying. */
export async function decodeInvoice(text: string): Promise<SignedInvoice> {
  let decoded: { hrp: string; payload: Uint8Array };
  try {
    decoded = decodeBech32m(text);
  } catch (err) {
    if (err instanceof Bech32mError)
      throw new InvoiceError("ENCODING", err.message);
    throw err;
  }
  if (decoded.hrp !== INVOICE_PREFIX)
    throw new InvoiceError(
      "PREFIX",
      `prefix '${decoded.hrp}' is not '${INVOICE_PREFIX}'`,
    );
  const bytes = decoded.payload;
  if (bytes.length <= TERMS_BYTES)
    throw new InvoiceError(
      "LENGTH",
      `${bytes.length} bytes carry no terms and address`,
    );
  if (bytes[0] !== INVOICE_VERSION)
    throw new InvoiceError(
      "VERSION",
      `invoice version ${bytes[0]} is not ${INVOICE_VERSION}; update the wallet to pay it`,
    );
  let at = 1;
  const take = (n: number): Uint8Array => bytes.subarray(at, (at += n));
  const assetId = readBe(take(FIELD_BYTES));
  const value = readBe(take(VALUE_BYTES));
  const id = readBe(take(FIELD_BYTES));
  const expiry = readBe(take(EXPIRY_BYTES));
  let R: AffinePoint;
  try {
    R = await decompressPoint(take(FIELD_BYTES));
  } catch (err) {
    if (err instanceof GrumpkinError)
      throw new InvoiceError("POINT", `signature R: ${err.message}`);
    throw err;
  }
  const z = readBe(take(FIELD_BYTES));
  let address: PaymentAddress;
  try {
    address = await decodeAddress(
      encodeBech32m(ADDRESS_PREFIX, bytes.subarray(at)),
    );
  } catch (err) {
    if (err instanceof AddressDecodeError)
      throw new InvoiceError("ADDRESS", err.message);
    throw err;
  }
  const signed: SignedInvoice = {
    invoice: { address, assetId, value, id, expiry },
    R,
    z,
  };
  if ((await encodeInvoice(signed)) !== text.toLowerCase())
    throw new InvoiceError(
      "NON_CANONICAL",
      "the string is not the one its encoder writes; re-copy it from the payee",
    );
  return signed;
}
