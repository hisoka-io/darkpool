import { poseidon2Permutation } from "@aztec/foundation/crypto";
import { Fr } from "@aztec/foundation/fields";
import { keccak256, toUtf8Bytes } from "ethers";

/** Poseidon2 (eprint 2023/323, t = 4, rate 3) as a sponge with a domain tag in the capacity word, after the SAFE
 *  sponge API (eprint 2023/522): IV = len * 2^64 + tag. Tag 0 is the plain Poseidon2 hash; every other tag is a
 *  separate domain at zero extra permutations. */
const RATE = 3;
const TWO_POW_64 = 1n << 64n;

export class SpongeError extends Error {
  constructor(message: string) {
    super(`tagged sponge: ${message}`);
  }
}

/** The top 8 bytes of keccak256(label), the tag convention of the version 2 note format. */
export function tagOf(label: string): bigint {
  return BigInt(keccak256(toUtf8Bytes(label)).slice(0, 18));
}

export async function taggedHash(
  tag: bigint,
  input: bigint[],
): Promise<bigint> {
  if (tag < 0n || tag >= TWO_POW_64) {
    throw new SpongeError(`tag ${tag} must lie in [0, 2^64)`);
  }
  for (const word of input) {
    if (word < 0n || word >= Fr.MODULUS) {
      throw new SpongeError(
        `input word ${word} is not a canonical field element`,
      );
    }
  }
  let state: Fr[] = [
    Fr.ZERO,
    Fr.ZERO,
    Fr.ZERO,
    new Fr(BigInt(input.length) * TWO_POW_64 + tag),
  ];
  const absorb = async (chunk: bigint[]): Promise<void> => {
    const next = state.map((word, i) =>
      i < chunk.length ? word.add(new Fr(chunk[i])) : word,
    );
    state = await poseidon2Permutation(next);
  };
  const full = Math.floor(input.length / RATE);
  for (let c = 0; c < full; c++) {
    await absorb(input.slice(c * RATE, c * RATE + RATE));
  }
  const rem = input.length % RATE;
  if (input.length === 0 || rem !== 0) {
    await absorb(input.slice(full * RATE));
  }
  return state[0].toBigInt();
}
