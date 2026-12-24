import { Fr } from "../crypto/fields.js";
import {
  AffinePoint,
  assertValidPoint,
  ecdhX,
  FR_MODULUS,
  JUBJUB_ORDER,
  pointFromX,
} from "./jubjub.js";
import { taggedHash } from "./sponge.js";
import { TAG } from "./tags.js";

// The note format. Fields, hashes and the version MUST match circuits-circom lib/note.circom (noteVersion()).
export const NOTE_VERSION = 2n;
export const NOTE_TYPE_SINGLE = 0n;
export const NOTE_TYPE_GROUP = 1n;
export const PARENTS_HIDDEN = 1n << 64n;
// parents at or above 2^65 are reserved for a later commitment to a list of input indexes, which takes a new
// payload version (it does not fit word 1 of the packed head); a decoder refuses them and every unassigned value.
export const PARENTS_RESERVED = 1n << 65n;
const TWO_POW_32 = 1n << 32n;
const TWO_POW_128 = 1n << 128n;
const TWO_POW_160 = 1n << 160n;
const TWO_POW_224 = 1n << 224n;
const TWO_POW_232 = 1n << 232n;
const TWO_POW_240 = 1n << 240n;

export interface Note {
  noteVersion: bigint;
  assetId: bigint;
  noteType: bigint;
  conditionsHash: bigint;
  value: bigint;
  owner: bigint;
  psi: bigint;
  parents: bigint;
  cMintX: bigint;
}

export class NoteFormatError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "NoteFormatError";
  }
}

const fr = (v: bigint): Fr => new Fr(v);

// asset_id = token + chain_id * 2^160 + asset_kind * 2^224; asset_kind 0 = ERC-20.
export function assetId(
  token: bigint,
  chainId: bigint,
  assetKind = 0n,
): bigint {
  if (token <= 0n || token >= TWO_POW_160)
    throw new NoteFormatError("token must be a non-zero 160-bit address");
  if (chainId <= 0n || chainId >= 1n << 64n)
    throw new NoteFormatError("chain id must be in [1, 2^64)");
  if (assetKind < 0n || assetKind >= 1n << 8n)
    throw new NoteFormatError("asset kind must fit one byte");
  return token + chainId * TWO_POW_160 + assetKind * TWO_POW_224;
}

export function packParents(a: bigint, b: bigint): bigint {
  if (a < 0n || a >= TWO_POW_32 || b < 0n || b >= TWO_POW_32) {
    throw new NoteFormatError("parent leaf indexes must be u32");
  }
  return a + b * TWO_POW_32;
}

// FROZEN widths and order, as circuits-circom circuits/lib/note.circom: asset and value stay outside the core, so a
// partial note's core is fixed before the pool supplies them.
export const CORE_WIDTH = 7;
export const LEAF_WIDTH = 3;

export function corePreimage(n: Note): bigint[] {
  return [
    n.noteVersion,
    n.noteType,
    n.conditionsHash,
    n.owner,
    n.psi,
    n.parents,
    n.cMintX,
  ];
}

export async function noteCore(n: Note): Promise<bigint> {
  return (await taggedHash(TAG.CORE, corePreimage(n).map(fr))).toBigInt();
}

// leaf = H_LEAF([core, asset_id, value]). Refuses what no circuit can mint or spend: a value of 2^128 or more, or
// an asset id outside the packed head.
export async function leafOf(
  core: bigint,
  assetId: bigint,
  value: bigint,
): Promise<bigint> {
  if (value < 0n || value >= TWO_POW_128)
    throw new NoteFormatError(`note value ${value} must be in [0, 2^128)`);
  if (assetId < 0n || assetId >= TWO_POW_232)
    throw new NoteFormatError(
      `asset id 0x${assetId.toString(16)} must be below 2^232`,
    );
  return (
    await taggedHash(TAG.LEAF, [fr(core), fr(assetId), fr(value)])
  ).toBigInt();
}

export async function noteLeaf(n: Note): Promise<bigint> {
  return leafOf(await noteCore(n), n.assetId, n.value);
}

export function packedHead(n: Note): [bigint, bigint] {
  return [
    n.assetId + n.noteType * TWO_POW_232 + n.noteVersion * TWO_POW_240,
    n.value + n.parents * TWO_POW_128,
  ];
}

export interface DecodedHead {
  noteVersion: bigint;
  noteType: bigint;
  assetId: bigint;
  value: bigint;
  parents: bigint;
}

export function unpackHead(w0: bigint, w1: bigint): DecodedHead {
  const noteVersion = w0 >> 240n;
  const noteType = (w0 >> 232n) & 0xffn;
  if (noteVersion !== NOTE_VERSION) {
    throw new NoteFormatError(
      `unsupported note version ${noteVersion} (expected ${NOTE_VERSION})`,
    );
  }
  const parents = w1 >> 128n;
  if (parents >= PARENTS_RESERVED)
    throw new NoteFormatError(
      `parents 0x${parents.toString(16)} is reserved for a later payload version`,
    );
  if (parents > PARENTS_HIDDEN)
    throw new NoteFormatError(
      `parents 0x${parents.toString(16)} is unassigned`,
    );
  return {
    noteVersion,
    noteType,
    assetId: w0 & (TWO_POW_232 - 1n),
    value: w1 & (TWO_POW_128 - 1n),
    parents,
  };
}

// The typed owner slot holds one of two kinds no public value tells apart: a key owner commits to its signing key; an
// account owner commits to a keystore account through a blinded handle, and the account's keystore leaf names the key.
// Both owner forms refuse a key that names no point: AK off Jubjub, or an NK.x that is the x of no point. Notes owned
// that way could never be spent, since a spend derives NK from its scalar in circuit.
//
// The third word is the owner tag: the address's recovery word R for a key owner, W = authorityWord(AK_d, R) for an
// account owner. A key owner commits to AK.x only, so AK and -AK name one owner; a signature under -AK needs -ask,
// which only the holder of ask can produce. A zero tag is refused: a note under it could never use the hash exit.
export async function keyOwner(
  ak: AffinePoint,
  nkX: bigint,
  ownerTag: bigint,
): Promise<bigint> {
  assertValidPoint(ak, "owner authority key AK");
  await pointFromX(nkX);
  nonZeroTag(ownerTag, "key owner tag R");
  return (
    await taggedHash(TAG.OWNER, [fr(ak.x), fr(nkX), fr(ownerTag)])
  ).toBigInt();
}

export async function addressHandle(
  accountId: bigint,
  blind: bigint,
): Promise<bigint> {
  return (await taggedHash(TAG.HANDLE, [fr(accountId), fr(blind)])).toBigInt();
}

export async function accountOwner(
  handle: bigint,
  nkX: bigint,
  ownerTag: bigint,
): Promise<bigint> {
  await pointFromX(nkX);
  nonZeroTag(ownerTag, "account owner tag W");
  return (
    await taggedHash(TAG.OWNER_ACCOUNT, [fr(handle), fr(nkX), fr(ownerTag)])
  ).toBigInt();
}

const PAYOUT_LIMIT = 1n << 160n;

/** `R = H_RECOVERY([rk, payout])`: the recovery word an address carries. `rk` is the address's hash-only recovery
 *  key; `payout` is 0 or a 160-bit address bound in advance. */
export async function recoveryWord(
  rk: bigint,
  payout: bigint,
): Promise<bigint> {
  if (rk <= 0n || rk >= FR_MODULUS)
    throw new NoteFormatError(
      `recovery key 0x${rk.toString(16)} must be a non-zero element of Fr`,
    );
  if (payout < 0n || payout >= PAYOUT_LIMIT)
    throw new NoteFormatError(
      `recovery payout 0x${payout.toString(16)} must be 0 or a 160-bit address`,
    );
  return (await taggedHash(TAG.RECOVERY, [fr(rk), fr(payout)])).toBigInt();
}

/** `W = H_OWNER_AUTHORITY([AK_d.x, AK_d.y, R])`: an account owner's tag, committing to the address's request key
 *  `AK_d` and its recovery word. Refuses `R = 0`, which the circuit cannot see through `W`. */
export async function authorityWord(
  akD: AffinePoint,
  recovery: bigint,
): Promise<bigint> {
  assertValidPoint(akD, "account address authority key AK_d");
  nonZeroTag(recovery, "account recovery word R");
  return (
    await taggedHash(TAG.OWNER_AUTHORITY, [fr(akD.x), fr(akD.y), fr(recovery)])
  ).toBigInt();
}

function nonZeroTag(tag: bigint, role: string): void {
  if (tag <= 0n || tag >= FR_MODULUS)
    throw new NoteFormatError(
      `${role} 0x${tag.toString(16)} must be a non-zero element of Fr`,
    );
}

function modQ(v: bigint): bigint {
  const r = v % JUBJUB_ORDER;
  return r < 0n ? r + JUBJUB_ORDER : r;
}

// The nullifier scalar an account spend proves for the address with base scalar nk and tweak rn: s = (nk + rn) mod q.
// q is below r, so s is the witness as it stands and no sign choice is needed. Reducing nk + rn mod r instead names
// another point, which the circuit refuses.
export function accountNullifierScalar(nk: bigint, rn: bigint): bigint {
  const s = modQ(nk + rn);
  if (s === 0n) throw new NoteFormatError("address scalar is zero mod q");
  return s;
}

export async function psiFromCek(cek: bigint): Promise<bigint> {
  return (await taggedHash(TAG.PSI, [fr(cek)])).toBigInt();
}

// nf = H_NF([(nk * C_mint).x, psi, leaf_index]); pending outside cryptographer review.
export async function nullifier(
  nk: bigint,
  cMint: AffinePoint,
  psi: bigint,
  leafIndex: bigint,
): Promise<bigint> {
  return (
    await taggedHash(TAG.NF, [
      fr(await ecdhX(nk, cMint)),
      fr(psi),
      fr(leafIndex),
    ])
  ).toBigInt();
}

// Compliance side of the same value: (c * NK).x == (nk * C).x; NK.y may carry either sign.
export async function nullifierFromCompliance(
  c: bigint,
  nk: AffinePoint,
  psi: bigint,
  leafIndex: bigint,
): Promise<bigint> {
  return (
    await taggedHash(TAG.NF, [fr(await ecdhX(c, nk)), fr(psi), fr(leafIndex)])
  ).toBigInt();
}
