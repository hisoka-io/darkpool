import { Fr } from "@aztec/foundation/fields";
import { AffinePoint, ecdhX, FR_MODULUS, GRUMPKIN_ORDER } from "./grumpkin.js";
import { taggedHash } from "./sponge.js";
import { TAG } from "./tags.js";

// The note format. MUST match Noir shared/src/note.nr and keys.nr.
export const NOTE_VERSION = 1n;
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

// FROZEN widths and order, as Noir note.nr: asset and value stay outside the core, so a partial note's core is fixed
// before the pool supplies them.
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
export async function keyOwner(ak: AffinePoint, nkX: bigint): Promise<bigint> {
  return (
    await taggedHash(TAG.OWNER, [fr(ak.x), fr(ak.y), fr(nkX)])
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
): Promise<bigint> {
  return (
    await taggedHash(TAG.OWNER_ACCOUNT, [fr(handle), fr(nkX)])
  ).toBigInt();
}

export interface AccountSpendScalars {
  // the spend circuit's nk: the address scalar (nk + rn) mod q, negated when it lands in [p, q)
  readonly nk: bigint;
  // the spend circuit's rn: chosen so that nk * G - rn * G is +-NK, the base point the keystore leaf names
  readonly rn: bigint;
}

function modQ(v: bigint): bigint {
  const r = v % GRUMPKIN_ORDER;
  return r < 0n ? r + GRUMPKIN_ORDER : r;
}

// The witness pair an account spend proves for the address with tweak rn. The address scalar s = (nk + rn) mod q is
// proven as is when below p; otherwise as q - s, whose point is -NK_d, and then the tweak moves to r = -(2nk + rn)
// mod q so that -NK_d - r * G = NK (or to r = -rn, giving -NK, if that one is below p). Reducing nk + rn mod p
// instead names another point, which the circuit refuses.
export function accountSpendScalars(
  nk: bigint,
  rn: bigint,
): AccountSpendScalars {
  const s = modQ(nk + rn);
  if (s === 0n) throw new NoteFormatError("address scalar is zero mod q");
  if (rn <= 0n || rn >= FR_MODULUS)
    throw new NoteFormatError(
      "address tweak must be a non-zero element of BN254 Fr",
    );
  if (s < FR_MODULUS) return { nk: s, rn };
  return { nk: GRUMPKIN_ORDER - s, rn: moveTweak(nk, rn) };
}

function moveTweak(nk: bigint, rn: bigint): bigint {
  for (const candidate of [modQ(-(2n * nk + rn)), modQ(-rn)]) {
    if (candidate < FR_MODULUS) return candidate;
  }
  throw new NoteFormatError("no tweak witness below p for this address");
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
