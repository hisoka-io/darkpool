import { describe, it, expect } from "vitest";
import {
  Poseidon,
  Poseidon2StateError,
  poseidon2Hash,
  poseidon2Permutation,
} from "../crypto/Poseidon";
import { Fr } from "../crypto/fields";
import { BASE_VECTORS } from "./helpers/baseVectors";

// The capacity word of the untagged hash is input count * 2^64, as in the circuits' and the Solidity sponge; it is
// what keeps hashes of different arities apart.
const LENGTH_SHIFT = 64n;
const RATE = 3;

const fr = (x: bigint): Fr => new Fr(x);

async function referenceSponge(message: bigint[]): Promise<Fr> {
  let state: Fr[] = [
    fr(0n),
    fr(0n),
    fr(0n),
    fr(BigInt(message.length) << LENGTH_SHIFT),
  ];
  for (let start = 0; start < message.length; start += RATE) {
    const block = message.slice(start, start + RATE);
    state = state.map((s, i) => (i < block.length ? s.add(fr(block[i])) : s));
    state = await poseidon2Permutation(state);
  }
  return state[0];
}

const A = 0x0c0ffeen;
const B = 0x2a5de47ed300af27b706aaa14762fc468f5cfc16cd8116eb6b09b0f2643ca2b9n;
const hash = (message: bigint[]): Promise<Fr> => Poseidon.hash(message.map(fr));

describe("Poseidon2 permutation, BLS12-381 t = 4", () => {
  // HorizenLabs/poseidon2 plain_implementations/src/poseidon2/poseidon2.rs, test kats, POSEIDON2_BLS_4_PARAMS.
  it("reproduces the reference known answer for [0, 1, 2, 3]", async () => {
    const out = await poseidon2Permutation([0n, 1n, 2n, 3n].map(fr));
    expect(out.map((w) => w.toBigInt())).toEqual([
      0x28ff6c4edf9768c08ae26290487e93449cc8bc155fc2fad92a344adceb3ada6dn,
      0x0e56f2b6fad25075aa93560185b70e2b180ed7e269159c507c288b6747a0db2dn,
      0x6d8196f28da6006bb89b3df94600acdc03d0ba7c2b0f3f4409a54c1db6bf30d0n,
      0x07cfb49540ee456cce38b8a7d1a930a57ffc6660737f6589ef184c5e15334e36n,
    ]);
  });

  it("matches the model on every permutation vector", async () => {
    for (const v of BASE_VECTORS.permutation) {
      const out = await poseidon2Permutation(v.in.map((w) => fr(BigInt(w))));
      expect(out.map((w) => w.toString())).toEqual(v.out);
    }
  });

  it("refuses a state that is not four words", async () => {
    await expect(
      poseidon2Permutation([1n, 2n, 3n].map(fr)),
    ).rejects.toBeInstanceOf(Poseidon2StateError);
    await expect(
      poseidon2Permutation([1n, 2n, 3n, 4n, 5n].map(fr)),
    ).rejects.toBeInstanceOf(Poseidon2StateError);
  });
});

describe("Poseidon2 length IV", () => {
  it.each([
    ["1 input", [A]],
    ["2 inputs", [A, B]],
    ["3 inputs, trailing zero", [A, B, 0n]],
    ["8 inputs", [A, B, 3n, 4n, 5n, 6n, 7n, 0n]],
  ])(
    "seeds the capacity with length * 2^64 (%s)",
    async (_label: string, message: bigint[]) => {
      expect((await hash(message)).toBigInt()).toBe(
        (await referenceSponge(message)).toBigInt(),
      );
    },
  );

  it("keeps a zero-padded message apart from the shorter one", async () => {
    const h1 = await hash([A]);
    const h2Padded = await hash([A, 0n]);
    const h2 = await hash([A, B]);
    const h3 = await hash([A, B, 0n]);
    const h8 = await hash([A, B, 0n, 0n, 0n, 0n, 0n, 0n]);
    const zeroIv = (await poseidon2Permutation([A, B, 0n, 0n].map(fr)))[0];
    expect(h1.equals(h2Padded)).toBe(false);
    expect(h2.equals(h3)).toBe(false);
    expect(h2.equals(h8)).toBe(false);
    expect(h3.equals(h8)).toBe(false);
    expect(zeroIv.equals(h2)).toBe(false);
    expect(zeroIv.equals(h3)).toBe(false);
  });

  it("matches the model's untagged hashes at every arity, the empty input included", async () => {
    const untagged = BASE_VECTORS.sponge.filter((v) => v.tag === "0x0");
    expect(untagged.map((v) => v.inputs.length)).toEqual([
      0, 1, 2, 3, 3, 4, 8, 8, 3, 3, 6,
    ]);
    for (const v of untagged) {
      const inputs = v.inputs.map((w) => fr(BigInt(w)));
      expect((await poseidon2Hash(inputs)).toString()).toBe(v.hash);
    }
  });
});
