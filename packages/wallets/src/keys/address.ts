import {
  type AffinePoint,
  assertValidPoint,
  FR_MODULUS,
  GrumpkinError,
  pointFromX,
} from "../note/grumpkin.js";
import { accountOwner, authorityWord, keyOwner } from "../note/note.js";
import { Bech32mError, decodeBech32m, encodeBech32m } from "./bech32m.js";
import { isGrumpkinX } from "./curve.js";
import { getAddress } from "ethers";

/**
 * A payment address as a payer holds it. Every item is per address (three independent tweaks and, for an account,
 * a per-address blind), so two addresses of one account share none of them.
 *
 * - `authority` is `AK_d`. A key address's owner commits to it; on an account address it is the key a payment
 *   request is signed with, and the owner commits to `handle` instead.
 * - `nkX` is `NK_d.x`, word 4 of the payment ciphertext and the owner's nullifier point.
 * - `viewX` is `V_d.x`: the static discovery tag of every payment to this address and the CEK wrap key.
 * - `recovery` is `R_d`, the address's recovery word. The owner commits to it (a key owner directly, an account owner
 *   through `W = authorityWord(AK_d, R_d)`), so a payer that rewrites it computes an owner nobody can spend.
 * - `pool` is the pool deployment `R_d` was derived for (a checksummed EVM address). Recovery words are per deployment,
 *   so a payer pays the address only on that pool.
 */
export interface PaymentAddress {
  readonly chainId: bigint;
  readonly authority: AffinePoint;
  readonly nkX: bigint;
  readonly viewX: bigint;
  readonly handle: bigint | null;
  readonly recovery: bigint;
  readonly pool: string;
  readonly expiry: bigint | null;
  /** Items of a type this wallet does not know and may ignore, kept so the string re-encodes exactly. */
  readonly ignoredItems: readonly AddressItem[];
}

export interface AddressItem {
  readonly type: number;
  readonly value: Uint8Array;
}

/** The word the owner's third slot carries: `R_d` for a key address, `W_d = authorityWord(AK_d, R_d)` for an account
 *  address. A witness builder passes it as the payee's (or spender's) owner tag. */
export async function addressOwnerTag(
  address: PaymentAddress,
): Promise<bigint> {
  return address.handle === null
    ? address.recovery
    : authorityWord(address.authority, address.recovery);
}

export async function addressOwner(address: PaymentAddress): Promise<bigint> {
  const tag = await addressOwnerTag(address);
  return address.handle === null
    ? keyOwner(address.authority, address.nkX, tag)
    : accountOwner(address.handle, address.nkX, tag);
}

/** The discovery tag of every payment to the address (one static tag per address). */
export function addressTag(address: PaymentAddress): bigint {
  return address.viewX;
}

export const ADDRESS_PREFIX = "hiso";
export const ADDRESS_VERSION = 2;

// Item types, in the order a canonical string carries them. Types 0x80 to 0xff are must-understand: a wallet that
// meets one it does not know refuses the address, so an address that asks for a behaviour (an expiry) is never paid
// by a wallet that would ignore it. Unknown types below 0x80 are skipped. RECOVERY is required and must-understand: a
// payer that ignored it would compute an owner nobody can spend. POOL is required and must-understand: the recovery
// word belongs to one pool deployment, and a payer that ignored it could pay a note the payee never counts.
export const ADDRESS_ITEM = {
  AUTHORITY: 0x01,
  NULLIFIER_X: 0x02,
  VIEW_X: 0x03,
  HANDLE: 0x04,
  EXPIRY: 0x80,
  RECOVERY: 0x81,
  POOL: 0x82,
} as const;
export const MUST_UNDERSTAND_FROM = 0x80;

const FIELD_BYTES = 32;
const CHAIN_ID_BYTES = 8;
const EXPIRY_BYTES = 8;
const POOL_BYTES = 20;
const ITEM_HEADER_BYTES = 2;
const PARITY_BIT = 1n << 255n;
const TWO_POW_64 = 1n << 64n;
// Prefixes of base58check strings no current wallet issues (a body after an underscore); refused before any parse.
const REMOVED_PREFIXES = ["hiso_", "hisopub_"];

export type AddressDecodeFailure =
  | "REMOVED_FORMAT"
  | "PREFIX"
  | "ENCODING"
  | "CHECKSUM"
  | "VERSION"
  | "LENGTH"
  | "ITEM_ORDER"
  | "MISSING_ITEM"
  | "MUST_UNDERSTAND"
  | "POINT"
  | "NON_CANONICAL"
  | "WRONG_CHAIN"
  | "WRONG_POOL"
  | "EXPIRED";

export class AddressDecodeError extends Error {
  constructor(
    readonly reason: AddressDecodeFailure,
    message: string,
  ) {
    super(`payment address: ${message}`);
    this.name = "AddressDecodeError";
  }
}

export class AddressEncodeError extends Error {
  constructor(message: string) {
    super(`payment address: ${message}`);
    this.name = "AddressEncodeError";
  }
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

function fieldItem(name: string, v: bigint): Uint8Array {
  if (v <= 0n || v >= FR_MODULUS)
    throw new AddressEncodeError(
      `${name} 0x${v.toString(16)} must be a non-zero element of Fr`,
    );
  return be(v, FIELD_BYTES);
}

// x below r fits 255 bits, so the top bit of the 32 bytes carries the parity of y.
export function compressPoint(p: AffinePoint, role: string): Uint8Array {
  assertValidPoint(p, role);
  return be(p.x | ((p.y & 1n) === 1n ? PARITY_BIT : 0n), FIELD_BYTES);
}

export async function decompressPoint(bytes: Uint8Array): Promise<AffinePoint> {
  const word = readBe(bytes);
  const x = word & (PARITY_BIT - 1n);
  const odd = (word & PARITY_BIT) !== 0n;
  const lifted = await pointFromX(x);
  const y =
    (lifted.y & 1n) === (odd ? 1n : 0n) ? lifted.y : FR_MODULUS - lifted.y;
  return { x, y };
}

function poolItem(pool: string): Uint8Array {
  let canonical: string;
  try {
    canonical = getAddress(pool);
  } catch {
    throw new AddressEncodeError(`pool '${pool}' is not an EVM address`);
  }
  const v = BigInt(canonical);
  if (v === 0n) throw new AddressEncodeError("pool is the zero address");
  return be(v, POOL_BYTES);
}

async function assertNamesPoint(name: string, x: bigint): Promise<void> {
  try {
    await pointFromX(x);
  } catch (err) {
    if (err instanceof GrumpkinError)
      throw new AddressDecodeError(
        "POINT",
        `${name} is not the x of a Jubjub point: ${err.message}`,
      );
    throw err;
  }
}

function item(type: number, value: Uint8Array): Uint8Array {
  const out = new Uint8Array(ITEM_HEADER_BYTES + value.length);
  out[0] = type;
  out[1] = value.length;
  out.set(value, ITEM_HEADER_BYTES);
  return out;
}

/**
 * `hiso1...`: bech32m over `version (1 byte) || chain id (8 bytes) || items`, each item `type (1) || length (1) ||
 * value`, types strictly ascending. Points travel as 32-byte x coordinates; the authority key carries its y parity
 * in the top bit.
 */
export async function encodeAddress(address: PaymentAddress): Promise<string> {
  if (address.chainId <= 0n || address.chainId >= TWO_POW_64)
    throw new AddressEncodeError("chain id must be in [1, 2^64)");
  for (const [name, x] of [
    ["NK.x", address.nkX],
    ["V.x", address.viewX],
  ] as const) {
    fieldItem(name, x);
    if (!(await isGrumpkinX(x)))
      throw new AddressEncodeError(`${name} is not the x of a Jubjub point`);
  }
  const items: Array<[number, Uint8Array]> = [
    [
      ADDRESS_ITEM.AUTHORITY,
      compressPoint(address.authority, "address authority key"),
    ],
    [ADDRESS_ITEM.NULLIFIER_X, fieldItem("NK.x", address.nkX)],
    [ADDRESS_ITEM.VIEW_X, fieldItem("V.x", address.viewX)],
  ];
  if (address.handle !== null)
    items.push([ADDRESS_ITEM.HANDLE, fieldItem("handle", address.handle)]);
  items.push([
    ADDRESS_ITEM.RECOVERY,
    fieldItem("recovery word", address.recovery),
  ]);
  items.push([ADDRESS_ITEM.POOL, poolItem(address.pool)]);
  if (address.expiry !== null) {
    if (address.expiry <= 0n || address.expiry >= TWO_POW_64)
      throw new AddressEncodeError("expiry must be in [1, 2^64)");
    items.push([ADDRESS_ITEM.EXPIRY, be(address.expiry, EXPIRY_BYTES)]);
  }
  for (const extra of address.ignoredItems) {
    if (
      extra.type >= MUST_UNDERSTAND_FROM ||
      Object.values(ADDRESS_ITEM).includes(
        extra.type as (typeof ADDRESS_ITEM)[keyof typeof ADDRESS_ITEM],
      ) ||
      extra.type === 0 ||
      extra.value.length > 0xff
    )
      throw new AddressEncodeError(
        `item type 0x${extra.type.toString(16)} cannot ride as an ignored item`,
      );
    items.push([extra.type, extra.value]);
  }
  items.sort((a, b) => a[0] - b[0]);
  for (let i = 1; i < items.length; i++)
    if (items[i][0] === items[i - 1][0])
      throw new AddressEncodeError(
        `item type 0x${items[i][0].toString(16)} appears twice`,
      );
  const parts = [
    Uint8Array.of(ADDRESS_VERSION),
    be(address.chainId, CHAIN_ID_BYTES),
    ...items.map(([t, v]) => item(t, v)),
  ];
  const payload = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) {
    payload.set(p, at);
    at += p.length;
  }
  return encodeBech32m(ADDRESS_PREFIX, payload);
}

const FIXED_LENGTH: Record<number, number> = {
  [ADDRESS_ITEM.AUTHORITY]: FIELD_BYTES,
  [ADDRESS_ITEM.NULLIFIER_X]: FIELD_BYTES,
  [ADDRESS_ITEM.VIEW_X]: FIELD_BYTES,
  [ADDRESS_ITEM.HANDLE]: FIELD_BYTES,
  [ADDRESS_ITEM.EXPIRY]: EXPIRY_BYTES,
  [ADDRESS_ITEM.RECOVERY]: FIELD_BYTES,
  [ADDRESS_ITEM.POOL]: POOL_BYTES,
};

function decodedField(name: string, bytes: Uint8Array): bigint {
  const v = readBe(bytes);
  if (v === 0n || v >= FR_MODULUS)
    throw new AddressDecodeError(
      "NON_CANONICAL",
      `${name} 0x${v.toString(16)} is not a non-zero element of Fr`,
    );
  return v;
}

/** Decodes the exact string an encoder writes for its address and nothing else: a removed-format string, a wrong
 *  prefix, a bad checksum, an unknown version or must-understand item, a field or point out of range, or a string
 *  that re-encodes differently is refused with a typed reason. */
export async function decodeAddress(text: string): Promise<PaymentAddress> {
  const lower = text.toLowerCase();
  if (REMOVED_PREFIXES.some((p) => lower.startsWith(p)))
    throw new AddressDecodeError(
      "REMOVED_FORMAT",
      `'${text.slice(0, text.indexOf("_") + 1)}' strings belong to a removed format and cannot be paid; ask the payee for a '${ADDRESS_PREFIX}1' address`,
    );
  let decoded: { hrp: string; payload: Uint8Array };
  try {
    decoded = decodeBech32m(text);
  } catch (err) {
    if (err instanceof Bech32mError)
      throw new AddressDecodeError(
        err.reason === "CHECKSUM" ? "CHECKSUM" : "ENCODING",
        err.message,
      );
    throw err;
  }
  if (decoded.hrp !== ADDRESS_PREFIX)
    throw new AddressDecodeError(
      "PREFIX",
      `prefix '${decoded.hrp}' is not '${ADDRESS_PREFIX}'`,
    );
  const bytes = decoded.payload;
  if (bytes.length < 1 + CHAIN_ID_BYTES)
    throw new AddressDecodeError(
      "LENGTH",
      `${bytes.length} bytes carry no version and chain id`,
    );
  if (bytes[0] !== ADDRESS_VERSION)
    throw new AddressDecodeError(
      "VERSION",
      bytes[0] < ADDRESS_VERSION
        ? `address version ${bytes[0]} is not ${ADDRESS_VERSION}: no current wallet restores a payment to it; ask the payee for a new address`
        : `address version ${bytes[0]} is not ${ADDRESS_VERSION}; update the wallet to pay it`,
    );
  const chainId = readBe(bytes.subarray(1, 1 + CHAIN_ID_BYTES));
  if (chainId === 0n)
    throw new AddressDecodeError("NON_CANONICAL", "chain id is 0");
  const found = new Map<number, Uint8Array>();
  const ignoredItems: AddressItem[] = [];
  let at = 1 + CHAIN_ID_BYTES;
  let last = 0;
  while (at < bytes.length) {
    if (at + ITEM_HEADER_BYTES > bytes.length)
      throw new AddressDecodeError("LENGTH", `item header cut at byte ${at}`);
    const type = bytes[at];
    const length = bytes[at + 1];
    const value = bytes.slice(
      at + ITEM_HEADER_BYTES,
      at + ITEM_HEADER_BYTES + length,
    );
    if (value.length !== length)
      throw new AddressDecodeError(
        "LENGTH",
        `item 0x${type.toString(16)} declares ${length} bytes, ${value.length} remain`,
      );
    if (type <= last)
      throw new AddressDecodeError(
        "ITEM_ORDER",
        `item 0x${type.toString(16)} after 0x${last.toString(16)}: types must strictly ascend`,
      );
    last = type;
    at += ITEM_HEADER_BYTES + length;
    const fixed = FIXED_LENGTH[type];
    if (fixed !== undefined) {
      if (length !== fixed)
        throw new AddressDecodeError(
          "LENGTH",
          `item 0x${type.toString(16)} must be ${fixed} bytes, got ${length}`,
        );
      found.set(type, value);
    } else if (type >= MUST_UNDERSTAND_FROM) {
      throw new AddressDecodeError(
        "MUST_UNDERSTAND",
        `item 0x${type.toString(16)} must be understood to pay this address and this wallet does not know it`,
      );
    } else {
      ignoredItems.push({ type, value });
    }
  }
  const required = (type: number, name: string): Uint8Array => {
    const v = found.get(type);
    if (v === undefined)
      throw new AddressDecodeError("MISSING_ITEM", `no ${name} item`);
    return v;
  };
  let authority: AffinePoint;
  try {
    authority = await decompressPoint(
      required(ADDRESS_ITEM.AUTHORITY, "authority key"),
    );
  } catch (err) {
    if (err instanceof GrumpkinError)
      throw new AddressDecodeError("POINT", `authority key: ${err.message}`);
    throw err;
  }
  const nkX = decodedField("NK.x", required(ADDRESS_ITEM.NULLIFIER_X, "NK.x"));
  const viewX = decodedField("V.x", required(ADDRESS_ITEM.VIEW_X, "V.x"));
  await assertNamesPoint("NK.x", nkX);
  await assertNamesPoint("V.x", viewX);
  const recovery = decodedField(
    "recovery word",
    required(ADDRESS_ITEM.RECOVERY, "recovery word"),
  );
  const poolWord = readBe(required(ADDRESS_ITEM.POOL, "pool"));
  if (poolWord === 0n)
    throw new AddressDecodeError("NON_CANONICAL", "pool item holds 0");
  const pool = getAddress(
    `0x${poolWord.toString(16).padStart(2 * POOL_BYTES, "0")}`,
  );
  const handleBytes = found.get(ADDRESS_ITEM.HANDLE);
  const expiryBytes = found.get(ADDRESS_ITEM.EXPIRY);
  const expiry = expiryBytes === undefined ? null : readBe(expiryBytes);
  if (expiry === 0n)
    throw new AddressDecodeError("NON_CANONICAL", "expiry item holds 0");
  const address: PaymentAddress = {
    chainId,
    authority,
    nkX,
    viewX,
    handle:
      handleBytes === undefined ? null : decodedField("handle", handleBytes),
    recovery,
    pool,
    expiry,
    ignoredItems,
  };
  if ((await encodeAddress(address)) !== lower)
    throw new AddressDecodeError(
      "NON_CANONICAL",
      "the string is not the one its encoder writes; re-copy it from the wallet that issued it",
    );
  return address;
}

/** What a payer checks before paying: the address names this pool and its chain, and has not expired. */
export function assertPayable(
  address: PaymentAddress,
  chainId: bigint,
  pool: string,
  now: bigint,
): void {
  if (address.chainId !== chainId)
    throw new AddressDecodeError(
      "WRONG_CHAIN",
      `address is for chain ${address.chainId}, the pool is on chain ${chainId}`,
    );
  if (BigInt(address.pool) !== BigInt(getAddress(pool)))
    throw new AddressDecodeError(
      "WRONG_POOL",
      `address is for pool ${address.pool}, the payment is on pool ${getAddress(pool)}; ask the payee for an address on this pool`,
    );
  if (address.expiry !== null && now >= address.expiry)
    throw new AddressDecodeError(
      "EXPIRED",
      `address expired at ${address.expiry} (now ${now})`,
    );
}
