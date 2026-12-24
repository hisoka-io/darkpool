/**
 * One party's side of a Kage settlement, built from the wallet's own keys so a seed-only restore rebuilds it. Each
 * trader proves the one side statement about its own note and mints three notes in it: its change, what it receives
 * (both self outputs under its own `tau_int`) and its own solver fee (under its own `tau_out`, with the sender record
 * that names the fee's payee). Every word is keyed by the nullifier of the note the party spends and by the note's
 * place in the party's own statement, never by the order the two sides are submitted in: no proof carries a role, so
 * whoever submits the pair chooses which side the pool takes first. Two parties never share a stream, and a wallet
 * that is both parties (or the solver too) finds each side under its own input.
 */
import {
  cekFor,
  encryptWords,
  selfPlaintext,
  wrapCek,
} from "../note/cipher.js";
import { getAddress } from "ethers";
import {
  type AffinePoint,
  fixedBase,
  FR_MODULUS,
  GrumpkinError,
  pointFromX,
} from "../note/grumpkin.js";
import {
  NOTE_TYPE_SINGLE,
  NOTE_VERSION,
  noteLeaf,
  PARENTS_HIDDEN,
  psiFromCek,
} from "../note/note.js";
import type { SenderRecord } from "../note/record.js";
import type { FullViewingKey } from "../keys/account.js";
import {
  type PaymentAddress,
  addressOwner,
  assertPayable,
} from "../keys/address.js";
import { Bech32mError, decodeBech32m, encodeBech32m } from "../keys/bech32m.js";
import { paymentEphemeral, transactionSecrets } from "../keys/ephemeral.js";
import { writeSenderRecord } from "../keys/sent.js";
import {
  type MintedOutput,
  type MintedPayment,
  type NoteHolder,
  OutputError,
  type OutputValue,
  type OwnedNote,
  selfOutputOf,
} from "./outputs.js";

/** Where a side's three notes sit in its own statement (kage_side.circom: change, received, fee). The pool inserts
 *  them in this order, the first side's before the second's. */
export const SIDE_POSITIONS = { change: 0n, received: 1n, fee: 2n } as const;

/** The notes one side mints. */
export const SIDE_OUTPUTS = 3;

/** A solver fee note: an unmemoed payment, five words under the leaf-keyed stream, its CEK wrapped to the payee. */
export async function mintFeeOutput(
  eph: bigint,
  compliance: AffinePoint,
  payee: PaymentAddress,
  amount: OutputValue,
): Promise<MintedPayment> {
  const owner = await addressOwner(payee);
  if (owner === 0n) throw new OutputError("note owner must be non-zero");
  const cek = await cekFor(eph, compliance);
  const note = {
    noteVersion: NOTE_VERSION,
    assetId: amount.assetId,
    noteType: NOTE_TYPE_SINGLE,
    conditionsHash: 0n,
    value: amount.value,
    owner,
    psi: await psiFromCek(cek),
    parents: PARENTS_HIDDEN,
    cMintX: compliance.x,
  };
  const leaf = await noteLeaf(note);
  return {
    eph,
    note,
    leaf,
    ephX: (await fixedBase(eph)).x,
    cek,
    tag: payee.viewX,
    cekWrap: await wrapCek(cek, eph, await pointFromX(payee.viewX)),
    ciphertext: await encryptWords(
      cek,
      { leaf },
      selfPlaintext(note, payee.nkX),
    ),
  };
}

export class SwapOrderError extends Error {
  constructor(message: string) {
    super(`swap order: ${message}`);
    this.name = "SwapOrderError";
  }
}

/**
 * What the taker hands the maker (and a solver) to have its order filled, in the taker's own terms: it gives
 * `giveValue` of `giveAssetId` to the maker and receives `wantValue` of `wantAssetId`; fees and change come on top,
 * out of each party's own note. `salt` seals both legs of both sides, so whoever holds it can recognise the fill on
 * chain and, while the taker's side names no partner, fill it; the taker's wallet draws a fresh one for each order.
 * Neither side settles after `expiry`. `takerNullifier` is the note behind the taker's side, which the maker's side
 * names as its only partner, and `complianceX` the compliance key both sides mint under: the pool takes no pair under
 * two keys.
 */
export interface SwapOrder {
  readonly giveAssetId: bigint;
  readonly giveValue: bigint;
  readonly wantAssetId: bigint;
  readonly wantValue: bigint;
  readonly salt: bigint;
  readonly expiry: bigint;
  readonly takerNullifier: bigint;
  readonly complianceX: bigint;
}

const TWO_POW_64 = 1n << 64n;
const TWO_POW_128 = 1n << 128n;
const TWO_POW_232 = 1n << 232n;

/**
 * Checks an order as it arrives from the other trader: every word is a bigint in the range the side statement
 * accepts, the two assets differ, the salt is a non-zero field element (a leg hides its asset and amount only behind
 * it) and the taker's side is still alive at `now`.
 */
export function assertSwapOrder(order: SwapOrder, now: bigint): void {
  assertSwapOrderWords(order);
  assertProofTime(now);
  if (order.expiry <= now)
    throw new SwapOrderError(
      `the order expired at ${order.expiry}, the proof time is ${now}`,
    );
}

// A missing or non-integer time compares false against every expiry, which would read an expired order as live.
function assertProofTime(now: bigint): void {
  if (typeof now !== "bigint" || now < 0n || now >= TWO_POW_64)
    throw new SwapOrderError(
      `the proof time ${String(now)} (${typeof now}) must be a uint64; an order's expiry is read against it`,
    );
}

function assertSwapOrderWords(order: SwapOrder): void {
  const given: unknown = order;
  if (typeof given !== "object" || given === null)
    throw new SwapOrderError(
      `${given === null ? "null" : typeof given} is no order`,
    );
  const word = (name: keyof SwapOrder): bigint => {
    const v: unknown = order[name];
    if (typeof v !== "bigint")
      throw new SwapOrderError(`${name} is ${typeof v}, not a bigint`);
    return v;
  };
  for (const name of ["giveAssetId", "wantAssetId"] as const) {
    const id = word(name);
    if (id <= 0n || id >= TWO_POW_232)
      throw new SwapOrderError(`${name} ${id} must be in [1, 2^232)`);
  }
  if (order.giveAssetId === order.wantAssetId)
    throw new SwapOrderError(
      `the order gives and wants one asset, ${order.giveAssetId}`,
    );
  for (const name of ["giveValue", "wantValue"] as const) {
    const v = word(name);
    if (v <= 0n || v >= TWO_POW_128)
      throw new SwapOrderError(`${name} ${v} must be in [1, 2^128)`);
  }
  const salt = word("salt");
  if (salt === 0n)
    throw new SwapOrderError(
      "salt is zero; an order draws a fresh uniform salt",
    );
  if (salt < 0n || salt >= FR_MODULUS)
    throw new SwapOrderError(
      `salt 0x${salt.toString(16)} is not a canonical field element`,
    );
  for (const name of ["takerNullifier", "complianceX"] as const) {
    const v = word(name);
    if (v <= 0n || v >= FR_MODULUS)
      throw new SwapOrderError(
        `${name} 0x${v.toString(16)} is not a non-zero canonical field element`,
      );
  }
  const expiry = word("expiry");
  if (expiry < 0n || expiry >= TWO_POW_64)
    throw new SwapOrderError(`expiry ${expiry} must fit uint64`);
}

/** The prefix of an encoded order. */
export const SWAP_ORDER_PREFIX = "hisoswap";
export const SWAP_ORDER_VERSION = 1;

const ORDER_LAYOUT = [
  ["version", 1],
  ["chainId", 8],
  ["pool", 20],
  ["giveAssetId", 32],
  ["giveValue", 16],
  ["wantAssetId", 32],
  ["wantValue", 16],
  ["salt", 32],
  ["expiry", 8],
  ["takerNullifier", 32],
  ["complianceX", 32],
] as const;

type OrderField = (typeof ORDER_LAYOUT)[number][0];

/** The byte length of an encoded order's payload: every order has it, so a string of another length is no order. */
export const SWAP_ORDER_BYTES = ORDER_LAYOUT.reduce(
  (sum, [, bytes]) => sum + bytes,
  0,
);

export type SwapOrderDecodeFailure =
  | "PREFIX"
  | "ENCODING"
  | "CHECKSUM"
  | "VERSION"
  | "LENGTH"
  | "NON_CANONICAL"
  | "POINT"
  | "WRONG_CHAIN"
  | "WRONG_POOL"
  | "EXPIRED";

export class SwapOrderDecodeError extends SwapOrderError {
  constructor(
    readonly reason: SwapOrderDecodeFailure,
    message: string,
  ) {
    super(message);
    this.name = "SwapOrderDecodeError";
  }
}

/** The pool an order is written for and read on. */
export interface SwapOrderVenue {
  readonly chainId: bigint;
  readonly pool: string;
}

function venueWords(at: SwapOrderVenue): { chainId: bigint; pool: bigint } {
  if (
    typeof at.chainId !== "bigint" ||
    at.chainId <= 0n ||
    at.chainId >= TWO_POW_64
  )
    throw new SwapOrderError(
      `chain id ${at.chainId} must be a non-zero uint64`,
    );
  let pool: bigint;
  try {
    pool = BigInt(getAddress(at.pool));
  } catch {
    throw new SwapOrderError(`pool '${at.pool}' is not an EVM address`);
  }
  if (pool === 0n) throw new SwapOrderError("pool is the zero address");
  return { chainId: at.chainId, pool };
}

async function assertComplianceX(x: bigint): Promise<void> {
  try {
    await pointFromX(x);
  } catch (err) {
    if (err instanceof GrumpkinError)
      throw new SwapOrderDecodeError(
        "POINT",
        `complianceX is the x of no key of the prime-order subgroup: ${err.message}`,
      );
    throw err;
  }
}

/**
 * The string one trader hands the other: `hisoswap1` and bech32m over version 1, the chain id, the pool and the
 * order's eight words at fixed widths. It holds the order's salt, so whoever reads it can recognise the fill on chain
 * and, while the taker's side names no partner, fill it: it travels over a channel only the two traders (and their
 * solver) read. Refuses an order whose words `decodeSwapOrder` would refuse.
 */
export async function encodeSwapOrder(
  order: SwapOrder,
  at: SwapOrderVenue,
): Promise<string> {
  assertSwapOrderWords(order);
  await assertComplianceX(order.complianceX);
  const values: Record<OrderField, bigint> = {
    version: BigInt(SWAP_ORDER_VERSION),
    ...venueWords(at),
    giveAssetId: order.giveAssetId,
    giveValue: order.giveValue,
    wantAssetId: order.wantAssetId,
    wantValue: order.wantValue,
    salt: order.salt,
    expiry: order.expiry,
    takerNullifier: order.takerNullifier,
    complianceX: order.complianceX,
  };
  const payload = new Uint8Array(SWAP_ORDER_BYTES);
  let end = 0;
  for (const [name, bytes] of ORDER_LAYOUT) {
    end += bytes;
    let v = values[name];
    for (let i = end - 1; i >= end - bytes; i--) {
      payload[i] = Number(v & 0xffn);
      v >>= 8n;
    }
  }
  return encodeBech32m(SWAP_ORDER_PREFIX, payload);
}

/**
 * Reads an order as it arrives from the other trader, for a side on pool `at` proved at time `now`. Accepts only the
 * string `encodeSwapOrder` writes for an order the side statement takes, in its lower-case spelling: another prefix,
 * upper or mixed case, a bad checksum, another version, a payload of another length (a cut string, or one with anything after the last word), a word outside its
 * range, a compliance key x that is the x of no key of the prime-order subgroup, another chain or pool, and an order
 * that has expired are each refused with a typed reason. A `now` that is no uint64 is refused before anything is read.
 */
export async function decodeSwapOrder(
  text: string,
  at: SwapOrderVenue & { readonly now: bigint },
): Promise<SwapOrder> {
  const here = venueWords(at);
  assertProofTime(at.now);
  if (typeof text !== "string")
    throw new SwapOrderDecodeError("ENCODING", `${typeof text} is no string`);
  if (text !== text.toLowerCase())
    throw new SwapOrderDecodeError(
      "ENCODING",
      "an order is written in lower case; re-copy it from the trader that wrote it",
    );
  let decoded: { hrp: string; payload: Uint8Array };
  try {
    decoded = decodeBech32m(text);
  } catch (err) {
    if (err instanceof Bech32mError)
      throw new SwapOrderDecodeError(
        err.reason === "CHECKSUM" ? "CHECKSUM" : "ENCODING",
        err.message,
      );
    throw err;
  }
  if (decoded.hrp !== SWAP_ORDER_PREFIX)
    throw new SwapOrderDecodeError(
      "PREFIX",
      `prefix '${decoded.hrp}' is not '${SWAP_ORDER_PREFIX}'`,
    );
  const bytes = decoded.payload;
  if (bytes.length < 1)
    throw new SwapOrderDecodeError("LENGTH", "the string carries no version");
  if (bytes[0] !== SWAP_ORDER_VERSION)
    throw new SwapOrderDecodeError(
      "VERSION",
      `order version ${bytes[0]} is not ${SWAP_ORDER_VERSION}; update the wallet to fill it`,
    );
  if (bytes.length !== SWAP_ORDER_BYTES)
    throw new SwapOrderDecodeError(
      "LENGTH",
      `an order is ${SWAP_ORDER_BYTES} bytes, the string carries ${bytes.length}`,
    );
  const values = {} as Record<OrderField, bigint>;
  let from = 0;
  for (const [name, width] of ORDER_LAYOUT) {
    let v = 0n;
    for (const b of bytes.subarray(from, from + width))
      v = (v << 8n) | BigInt(b);
    values[name] = v;
    from += width;
  }
  if (values.chainId === 0n || values.pool === 0n)
    throw new SwapOrderDecodeError(
      "NON_CANONICAL",
      "the order names chain 0 or the zero pool",
    );
  const order: SwapOrder = {
    giveAssetId: values.giveAssetId,
    giveValue: values.giveValue,
    wantAssetId: values.wantAssetId,
    wantValue: values.wantValue,
    salt: values.salt,
    expiry: values.expiry,
    takerNullifier: values.takerNullifier,
    complianceX: values.complianceX,
  };
  try {
    assertSwapOrderWords(order);
  } catch (err) {
    if (err instanceof SwapOrderError)
      throw new SwapOrderDecodeError("NON_CANONICAL", err.message);
    throw err;
  }
  await assertComplianceX(order.complianceX);
  if (values.chainId !== here.chainId)
    throw new SwapOrderDecodeError(
      "WRONG_CHAIN",
      `the order is for chain ${values.chainId}, this side is on chain ${here.chainId}`,
    );
  if (values.pool !== here.pool)
    throw new SwapOrderDecodeError(
      "WRONG_POOL",
      `the order is for pool 0x${values.pool.toString(16).padStart(40, "0")}, this side is on pool ${getAddress(at.pool)}; ask the taker for an order on this pool`,
    );
  if (order.expiry <= at.now)
    throw new SwapOrderDecodeError(
      "EXPIRED",
      `the order expired at ${order.expiry}, the proof time is ${at.now}`,
    );
  return order;
}

export interface SettleSide {
  /** The nullifier of the note this party spends: its `tau_int` and `tau_out` are keyed by it. */
  readonly nullifier: bigint;
  readonly change: { output: MintedOutput; holder: NoteHolder };
  readonly received: { output: MintedOutput; holder: NoteHolder };
  readonly fee: MintedPayment;
  /** The record this party signs in its bound hash and the module emits: the fee's payee under its `ovk`. */
  readonly record: SenderRecord;
}

/**
 * One party's notes: `change` in the asset it gives, `received` in the asset it wants (both owned as the circuit's
 * `self_owner` of `spender`), and its fee to `solver`, whose address must name the settling pool's chain and pool and
 * be unexpired at `at.now`.
 */
export async function settleSide(args: {
  fvk: FullViewingKey;
  nullifier: bigint;
  spender: OwnedNote;
  compliance: AffinePoint;
  parents: bigint;
  change: OutputValue;
  received: OutputValue;
  solver: PaymentAddress;
  fee: OutputValue;
  at: { chainId: bigint; pool: string; now: bigint };
}): Promise<SettleSide> {
  assertPayable(args.solver, args.at.chainId, args.at.pool, args.at.now);
  const at = SIDE_POSITIONS;
  const self = (position: bigint, amount: OutputValue) =>
    selfOutputOf(
      args.fvk,
      args.nullifier,
      position,
      args.spender,
      args.compliance,
      args.parents,
      amount,
    );
  const tx = await transactionSecrets(args.fvk, args.nullifier);
  const fee = await mintFeeOutput(
    await paymentEphemeral(tx, at.fee, args.solver.viewX),
    args.compliance,
    args.solver,
    args.fee,
  );
  return {
    nullifier: args.nullifier,
    change: await self(at.change, args.change),
    received: await self(at.received, args.received),
    fee,
    record: await writeSenderRecord(
      args.fvk,
      {
        kind: "spend",
        firstNullifier: args.nullifier,
        firstOutputLeaf: fee.leaf,
      },
      { leaf: fee.leaf, payeeViewX: args.solver.viewX },
    ),
  };
}
