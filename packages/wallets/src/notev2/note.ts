import { Fr } from "@aztec/foundation/fields";
import { AffinePoint, ecdhX } from "./grumpkin.js";
import { taggedHash } from "./sponge.js";
import { TAG } from "./tags.js";

// Note format v2. MUST match Noir v2/shared_v2/src/note.nr and keys.nr.
export const NOTE_VERSION_V2 = 2n;
export const NOTE_TYPE_SINGLE = 0n;
export const NOTE_TYPE_GROUP = 1n;
export const PARENTS_HIDDEN_V2 = 1n << 64n;
const TWO_POW_32 = 1n << 32n;
const TWO_POW_128 = 1n << 128n;
const TWO_POW_160 = 1n << 160n;
const TWO_POW_224 = 1n << 224n;
const TWO_POW_232 = 1n << 232n;
const TWO_POW_240 = 1n << 240n;

export interface NoteV2 {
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

export class NoteV2FormatError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "NoteV2FormatError";
  }
}

const fr = (v: bigint): Fr => new Fr(v);

// asset_id = token + chain_id * 2^160 + asset_kind * 2^224; asset_kind 0 = ERC-20.
export function assetIdV2(
  token: bigint,
  chainId: bigint,
  assetKind = 0n,
): bigint {
  if (token <= 0n || token >= TWO_POW_160)
    throw new NoteV2FormatError("token must be a non-zero 160-bit address");
  if (chainId <= 0n || chainId >= 1n << 64n)
    throw new NoteV2FormatError("chain id must be in [1, 2^64)");
  if (assetKind < 0n || assetKind >= 1n << 8n)
    throw new NoteV2FormatError("asset kind must fit one byte");
  return token + chainId * TWO_POW_160 + assetKind * TWO_POW_224;
}

export function packParentsV2(a: bigint, b: bigint): bigint {
  if (a < 0n || a >= TWO_POW_32 || b < 0n || b >= TWO_POW_32) {
    throw new NoteV2FormatError("parent leaf indexes must be u32");
  }
  return a + b * TWO_POW_32;
}

export async function leafV2(n: NoteV2): Promise<bigint> {
  const h = await taggedHash(TAG.LEAF, [
    fr(n.noteVersion),
    fr(n.assetId),
    fr(n.noteType),
    fr(n.conditionsHash),
    fr(n.value),
    fr(n.owner),
    fr(n.psi),
    fr(n.parents),
    fr(n.cMintX),
  ]);
  return h.toBigInt();
}

export function packedHead(n: NoteV2): [bigint, bigint] {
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
  if (noteVersion !== NOTE_VERSION_V2) {
    throw new NoteV2FormatError(`payload version ${noteVersion} is not v2`);
  }
  const parents = w1 >> 128n;
  if (parents > PARENTS_HIDDEN_V2)
    throw new NoteV2FormatError("packed parents exceed 2^64");
  return {
    noteVersion,
    noteType,
    assetId: w0 & (TWO_POW_232 - 1n),
    value: w1 & (TWO_POW_128 - 1n),
    parents,
  };
}

export async function ownerV2(ak: AffinePoint, nkX: bigint): Promise<bigint> {
  return (
    await taggedHash(TAG.OWNER, [fr(ak.x), fr(ak.y), fr(nkX)])
  ).toBigInt();
}

export async function psiV2(cek: bigint): Promise<bigint> {
  return (await taggedHash(TAG.PSI, [fr(cek)])).toBigInt();
}

// nf = H_NF([(nk * C_mint).x, psi, leaf_index]); pending outside cryptographer review.
export async function nullifierV2(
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
export async function nullifierV2FromCompliance(
  c: bigint,
  nk: AffinePoint,
  psi: bigint,
  leafIndex: bigint,
): Promise<bigint> {
  return (
    await taggedHash(TAG.NF, [fr(await ecdhX(c, nk)), fr(psi), fr(leafIndex)])
  ).toBigInt();
}

// Public memo id, recomputed by the pool when the memo is posted. MUST match Noir public_claim_v2.
export async function claimMemoIdV2(
  value: bigint,
  assetId: bigint,
  timelock: bigint,
  owner: bigint,
  salt: bigint,
): Promise<bigint> {
  return (
    await taggedHash(TAG.CLAIM, [
      fr(value),
      fr(assetId),
      fr(timelock),
      fr(owner),
      fr(salt),
    ])
  ).toBigInt();
}
