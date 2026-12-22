import { poseidon2Permutation, sponge } from "../crypto/Poseidon.js";
import { Fr } from "../crypto/fields.js";

// Poseidon2 (eprint 2023/323, t = 4, rate 3) with a domain tag in the capacity word, after the SAFE sponge API
// (eprint 2023/522): IV = len * 2^64 + tag. tag = 0 equals poseidon2Hash. MUST match the circuits' sponge.
const RATE = 3;
const TWO_POW_64 = 1n << 64n;

export class SpongeTagError extends Error {
  constructor(tag: bigint) {
    super(`sponge domain tag 0x${tag.toString(16)} must be in [0, 2^64)`);
    this.name = "SpongeTagError";
  }
}

export async function taggedHash(tag: bigint, inputs: Fr[]): Promise<Fr> {
  if (tag < 0n || tag >= TWO_POW_64) throw new SpongeTagError(tag);
  return sponge(new Fr(BigInt(inputs.length) * TWO_POW_64 + tag), inputs);
}

// S_0 = perm([cek, seed, 0, tag]), S_(i+1) = perm(S_i), three words per block. tag is ENC (seed = the note's leaf)
// or ENC_CORE (seed = a partial note's core). MUST match the circuits' keystream.
export async function keystream(
  tag: bigint,
  cek: Fr,
  seed: Fr,
  words: number,
): Promise<Fr[]> {
  if (tag < 0n || tag >= TWO_POW_64) throw new SpongeTagError(tag);
  let state: Fr[] = [cek, seed, Fr.ZERO, new Fr(tag)];
  const out: Fr[] = [];
  for (let i = 0; i < words; i++) {
    if (i % RATE === 0) state = await poseidon2Permutation(state);
    out.push(state[i % RATE]);
  }
  return out;
}

// Add-pad sign is locked: encrypt adds, decrypt subtracts.
export async function encrypt(
  tag: bigint,
  cek: Fr,
  seed: Fr,
  plaintext: Fr[],
): Promise<Fr[]> {
  const ks = await keystream(tag, cek, seed, plaintext.length);
  return plaintext.map((p, i) => p.add(ks[i]));
}

export async function decrypt(
  tag: bigint,
  cek: Fr,
  seed: Fr,
  ciphertext: Fr[],
): Promise<Fr[]> {
  const ks = await keystream(tag, cek, seed, ciphertext.length);
  return ciphertext.map((c, i) => c.sub(ks[i]));
}
