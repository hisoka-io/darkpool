import { packPoint, unpackPoint, Point, r } from "@zk-kit/baby-jubjub";
import bs58check from "bs58check";
import { assertBjjSubgroupPoint, isEvenY } from "./note/keys.js";

/** A private payment address: only the receiving point. Its derivation index stays with the wallet. */
export type HisokaAddress = {
  inPub: Point<bigint>;
};

/** Owner point of a `DarkPool.publicTransfer` memo: published in calldata, so it is a different key
 *  family from `HisokaAddress` and carries a different prefix to keep the two unmixable. */
export type HisokaPublicAddress = {
  ownerPub: Point<bigint>;
  index: bigint;
};

export type AddressDecodeFailure =
  | "PREFIX"
  | "WRONG_KIND"
  | "CHECKSUM"
  | "LENGTH"
  | "POINT"
  | "NON_CANONICAL";

export class AddressDecodeError extends Error {
  constructor(
    readonly reason: AddressDecodeFailure,
    message: string,
  ) {
    super(message);
    this.name = "AddressDecodeError";
  }
}

const ADDRESS_PREFIX = "hiso";
const PUBLIC_ADDRESS_PREFIX = "hisopub";
const FIELD_BYTES = 32;
// The older private form appended the derivation index after the point. It still decodes, to the point
// alone, so an address handed out before the change keeps receiving.
const LEGACY_INDEXED_BYTES = FIELD_BYTES * 2;
const PUBLIC_PAYLOAD_BYTES = FIELD_BYTES * 2;

function bigintTo32BufferBE(num: bigint): Buffer {
  if (num < 0n) {
    throw new Error("Cannot convert negative bigint to buffer.");
  }
  if (num >= 1n << 256n) {
    throw new Error("Value exceeds 32 bytes.");
  }
  return Buffer.from(num.toString(16).padStart(64, "0"), "hex");
}

function assertValidPoint(point: Point<bigint>): void {
  assertBjjSubgroupPoint(point, "Address point");
  if (!isEvenY(point)) {
    throw new Error("Address point has a non-canonical odd y.");
  }
}

function encodeBody(prefix: string, fields: readonly bigint[]): string {
  return `${prefix}_${bs58check.encode(Buffer.concat(fields.map(bigintTo32BufferBE)))}`;
}

function readFields(
  body: string,
  kind: string,
  lengths: readonly number[],
): bigint[] {
  let payload: Uint8Array;
  try {
    payload = bs58check.decode(body);
  } catch (cause) {
    throw new AddressDecodeError(
      "CHECKSUM",
      `${kind} failed its base58check checksum, so it was mistyped or corrupted: ${cause instanceof Error ? cause.message : String(cause)}`,
    );
  }
  if (!lengths.includes(payload.length)) {
    throw new AddressDecodeError(
      "LENGTH",
      `Invalid payload length. Expected ${lengths.join(" or ")} bytes, got ${payload.length}.`,
    );
  }
  const fields: bigint[] = [];
  for (let start = 0; start < payload.length; start += FIELD_BYTES) {
    const slice = Buffer.from(payload.subarray(start, start + FIELD_BYTES));
    fields.push(BigInt("0x" + slice.toString("hex")));
  }
  return fields;
}

function unpackAddressPoint(packed: bigint, kind: string): Point<bigint> {
  const point = unpackPoint(packed);
  if (!point) {
    throw new AddressDecodeError(
      "POINT",
      `${kind} does not carry a BabyJubJub point; it is corrupted or not a Hisoka address.`,
    );
  }
  return point;
}

// Several strings can name one point (an unreduced y, a sign bit on x = 0, a decoder that tolerates stray
// characters), and a wallet that normalised them would accept addresses no honest encoder emits. Only the
// exact string the encoder produces for the decoded point is accepted.
function assertCanonical(
  address: string,
  prefix: string,
  point: Point<bigint>,
  rest: readonly bigint[],
  kind: string,
): void {
  const reduced = point[0] < r && point[1] < r;
  if (!reduced || encodeBody(prefix, [packPoint(point), ...rest]) !== address) {
    throw new AddressDecodeError(
      "NON_CANONICAL",
      `${kind} is not in canonical form; re-copy it from the wallet that issued it.`,
    );
  }
}

function splitAddress(address: string): { prefix: string; body: string } {
  const parts = address.split("_");
  if (parts.length !== 2) {
    throw new AddressDecodeError(
      "PREFIX",
      "Invalid Hisoka address format or prefix.",
    );
  }
  return { prefix: parts[0], body: parts[1] };
}

export function encodeHisokaAddress(addr: HisokaAddress): string {
  assertValidPoint(addr.inPub);
  return encodeBody(ADDRESS_PREFIX, [packPoint(addr.inPub)]);
}

/** Accepts the point-only form and the older point-and-index form; the index is never returned. */
export function decodeHisokaAddress(address: string): HisokaAddress {
  const { prefix, body } = splitAddress(address);
  if (prefix === PUBLIC_ADDRESS_PREFIX) {
    throw new AddressDecodeError(
      "WRONG_KIND",
      `Wrong address kind: '${PUBLIC_ADDRESS_PREFIX}_' is a public receiving address, funded by DarkPool.publicTransfer from any wallet. Decode it with decodeHisokaPublicAddress; a private payment needs a '${ADDRESS_PREFIX}_' address.`,
    );
  }
  if (prefix !== ADDRESS_PREFIX) {
    throw new AddressDecodeError(
      "PREFIX",
      "Invalid Hisoka address format or prefix.",
    );
  }

  const kind = "Payment address";
  const fields = readFields(body, kind, [FIELD_BYTES, LEGACY_INDEXED_BYTES]);
  const point = unpackAddressPoint(fields[0], kind);
  assertCanonical(address, ADDRESS_PREFIX, point, fields.slice(1), kind);
  assertValidPoint(point);
  return { inPub: point };
}

export function encodeHisokaPublicAddress(addr: HisokaPublicAddress): string {
  // No even-y requirement: publicTransfer carries both owner coordinates, so `pub.x` never stands alone.
  assertBjjSubgroupPoint(addr.ownerPub, "Public address point");
  return encodeBody(PUBLIC_ADDRESS_PREFIX, [
    packPoint(addr.ownerPub),
    addr.index,
  ]);
}

export function decodeHisokaPublicAddress(
  address: string,
): HisokaPublicAddress {
  const { prefix, body } = splitAddress(address);
  if (prefix === ADDRESS_PREFIX) {
    throw new AddressDecodeError(
      "WRONG_KIND",
      `Wrong address kind: '${ADDRESS_PREFIX}_' is a private payment address whose point is the discovery tag of every private payment to it, and publishing it in a public memo would deanonymize those payments. Use a '${PUBLIC_ADDRESS_PREFIX}_' address for publicTransfer.`,
    );
  }
  if (prefix !== PUBLIC_ADDRESS_PREFIX) {
    throw new AddressDecodeError(
      "PREFIX",
      "Invalid Hisoka public address format or prefix.",
    );
  }

  const kind = "Public address";
  const fields = readFields(body, kind, [PUBLIC_PAYLOAD_BYTES]);
  const point = unpackAddressPoint(fields[0], kind);
  assertCanonical(address, PUBLIC_ADDRESS_PREFIX, point, fields.slice(1), kind);
  assertBjjSubgroupPoint(point, "Public address point");
  return { ownerPub: point, index: fields[1] };
}
