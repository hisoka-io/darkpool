import { ethers } from "hardhat";

/** BLS12-381 scalar field order r and base field order p (EIP-2537). */
export const SCALAR_ORDER =
  0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001n;
export const BASE_ORDER =
  0x1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaabn;

const FIELD_BYTES = 64;
export const PROOF_BYTES = 512;

// A proof is A (G1) || B (G2) || C (G1): eight base-field elements, each 16 zero bytes and 48 value bytes.
export const PROOF_ELEMENTS = [
  "A.x",
  "A.y",
  "B.x.c0",
  "B.x.c1",
  "B.y.c0",
  "B.y.c1",
  "C.x",
  "C.y",
] as const;
export type ProofElement = (typeof PROOF_ELEMENTS)[number];

export const PRECOMPILE_G1ADD = ethers.zeroPadValue("0x0b", 20);

export function flipByte(proof: string, at: number): string {
  const bytes = ethers.getBytesCopy(proof);
  bytes[at] ^= 0x01;
  return ethers.hexlify(bytes);
}

export function elementOffset(element: ProofElement): number {
  return PROOF_ELEMENTS.indexOf(element) * FIELD_BYTES;
}

export function readElement(proof: string, element: ProofElement): bigint {
  const at = elementOffset(element);
  return BigInt(ethers.dataSlice(proof, at, at + FIELD_BYTES));
}

export function withElement(
  proof: string,
  element: ProofElement,
  value: bigint,
): string {
  const at = elementOffset(element);
  return ethers.concat([
    ethers.dataSlice(proof, 0, at),
    ethers.toBeHex(value, FIELD_BYTES),
    ethers.dataSlice(proof, at + FIELD_BYTES),
  ]);
}

function negated(proof: string, elements: readonly ProofElement[]): string {
  return elements.reduce(
    (p, e) => withElement(p, e, BASE_ORDER - readElement(p, e)),
    proof,
  );
}

/** The proof with -A in place of A. */
export const negatedA = (proof: string): string => negated(proof, ["A.y"]);

/** The proof with -A and -B: another valid proof of the same statement, since e(-A, -B) = e(A, B). */
export const negatedAAndB = (proof: string): string =>
  negated(proof, ["A.y", "B.y.c0", "B.y.c1"]);

/** The proof with A and C exchanged. */
export function swappedAAndC(proof: string): string {
  return ethers.concat([
    ethers.dataSlice(proof, 384, 512),
    ethers.dataSlice(proof, 128, 384),
    ethers.dataSlice(proof, 0, 128),
  ]);
}
