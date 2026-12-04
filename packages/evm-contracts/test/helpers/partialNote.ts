import { poseidon2Permutation } from "@aztec/foundation/crypto";
import { Fr } from "@aztec/foundation/fields";
import { keccak256, toUtf8Bytes } from "ethers";

// Two-level note commitment and core-keyed stream cipher for the partial-note tests. Poseidon2 (eprint 2023/323,
// t = 4, rate 3) with IV = len * 2^64 + tag in the capacity word, after the SAFE sponge API (eprint 2023/522).
// MUST match contracts/test/PartialNoteHash.sol and the completion in PartialCompletionHarness.sol.

export const FR_MODULUS =
  21888242871839275222246405745257275088548364400416034343698204186575808495617n;
const RATE = 3;
const TWO_POW_64 = 1n << 64n;
const TWO_POW_128 = 1n << 128n;
const TWO_POW_160 = 1n << 160n;
const TWO_POW_232 = 1n << 232n;
const TWO_POW_240 = 1n << 240n;

export class PartialNoteError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "PartialNoteError";
  }
}

/** The top 8 bytes of keccak256(label): a capacity-word tag below 2^64. */
export function tagOf(label: string): bigint {
  return BigInt(keccak256(toUtf8Bytes(label)).slice(0, 18));
}

export const TAG = {
  CORE: 0x6132a3591f81f70fn,
  LEAF: 0x84b95c0b419a82dbn,
  ENC: 0x893e2fa23fc740b1n,
} as const;

export const TAG_LABELS: Record<keyof typeof TAG, string> = {
  CORE: "hisoka.note.core",
  LEAF: "hisoka.note.leaf",
  ENC: "hisoka.note.enc",
};

const fr = (v: bigint): Fr => {
  if (v < 0n || v >= FR_MODULUS)
    throw new PartialNoteError(`0x${v.toString(16)} is not a field element`);
  return new Fr(v);
};

export async function taggedHash(
  tag: bigint,
  inputs: bigint[],
): Promise<bigint> {
  if (tag < 0n || tag >= TWO_POW_64)
    throw new PartialNoteError(`tag 0x${tag.toString(16)} must be below 2^64`);
  let state: Fr[] = [
    Fr.ZERO,
    Fr.ZERO,
    Fr.ZERO,
    new Fr(BigInt(inputs.length) * TWO_POW_64 + tag),
  ];
  const words = inputs.map(fr);
  const full = Math.floor(words.length / RATE);
  for (let c = 0; c < full; c++) {
    for (let i = 0; i < RATE; i++) state[i] = state[i].add(words[c * RATE + i]);
    state = await poseidon2Permutation(state);
  }
  const rem = words.length % RATE;
  if (words.length === 0 || rem !== 0) {
    for (let j = 0; j < rem; j++)
      state[j] = state[j].add(words[full * RATE + j]);
    state = await poseidon2Permutation(state);
  }
  return state[0].toBigInt();
}

export interface NoteFields {
  noteVersion: bigint;
  noteType: bigint;
  conditionsHash: bigint;
  owner: bigint;
  psi: bigint;
  parents: bigint;
  cMintX: bigint;
  assetId: bigint;
  value: bigint;
}

export function coreWords(n: NoteFields): bigint[] {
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

export async function coreOf(n: NoteFields): Promise<bigint> {
  return taggedHash(TAG.CORE, coreWords(n));
}

export async function leafOf(
  core: bigint,
  assetId: bigint,
  value: bigint,
): Promise<bigint> {
  return taggedHash(TAG.LEAF, [core, assetId, value]);
}

/** asset_id = token + chain_id * 2^160 (kind 0, an ERC-20 or a vault share). */
export function assetIdOf(token: string, chainId: bigint): bigint {
  const t = BigInt(token);
  if (t === 0n || t >= TWO_POW_160)
    throw new PartialNoteError("token must be a non-zero 160-bit address");
  if (chainId <= 0n || chainId >= TWO_POW_64)
    throw new PartialNoteError("chain id must be in [1, 2^64)");
  return t + chainId * TWO_POW_160;
}

/** Plaintext of a payment output: packed head, conditions, owner, nk.x and two memo words. */
export function plaintextOf(
  n: NoteFields,
  nkX: bigint,
  memo: [bigint, bigint],
): bigint[] {
  if (n.value >= TWO_POW_128) throw new PartialNoteError("value must be u128");
  return [
    n.assetId + n.noteType * TWO_POW_232 + n.noteVersion * TWO_POW_240,
    n.value + n.parents * TWO_POW_128,
    n.conditionsHash,
    n.owner,
    nkX,
    memo[0],
    memo[1],
  ];
}

/** S_0 = perm([cek, core, 0, ENC]), S_(i+1) = perm(S_i), three words per block. */
export async function keystream(
  cek: bigint,
  core: bigint,
  words: number,
): Promise<bigint[]> {
  let state: Fr[] = [fr(cek), fr(core), Fr.ZERO, new Fr(TAG.ENC)];
  const out: bigint[] = [];
  for (let i = 0; i < words; i++) {
    if (i % RATE === 0) state = await poseidon2Permutation(state);
    out.push(state[i % RATE].toBigInt());
  }
  return out;
}

export async function encrypt(
  cek: bigint,
  core: bigint,
  plaintext: bigint[],
): Promise<bigint[]> {
  const ks = await keystream(cek, core, plaintext.length);
  return plaintext.map((p, i) => (fr(p).toBigInt() + ks[i]) % FR_MODULUS);
}

export async function decrypt(
  cek: bigint,
  core: bigint,
  ciphertext: bigint[],
): Promise<bigint[]> {
  const ks = await keystream(cek, core, ciphertext.length);
  return ciphertext.map(
    (c, i) => (fr(c).toBigInt() - ks[i] + FR_MODULUS) % FR_MODULUS,
  );
}

export interface DecodedNote {
  noteVersion: bigint;
  noteType: bigint;
  assetId: bigint;
  value: bigint;
  parents: bigint;
  conditionsHash: bigint;
  owner: bigint;
}

export function decodePlaintext(pt: bigint[]): DecodedNote {
  return {
    noteVersion: pt[0] >> 240n,
    noteType: (pt[0] >> 232n) & 0xffn,
    assetId: pt[0] & (TWO_POW_232 - 1n),
    value: pt[1] & (TWO_POW_128 - 1n),
    parents: pt[1] >> 128n,
    conditionsHash: pt[2],
    owner: pt[3],
  };
}
