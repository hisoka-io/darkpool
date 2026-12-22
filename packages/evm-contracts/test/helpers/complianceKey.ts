import { ethers } from "hardhat";

// Compliance keys for pools whose key verifier is a StatementHashVerifier: it takes the hash of a statement's packed
// words as the proof, so a test pins which statement the pool hands it.

export type JubjubKey = readonly [bigint, bigint];

/** k*G on Jubjub as (x, y) = (Edwards y, Edwards x): prime-order keys. */
export const KEY_G: JubjubKey = [
  0x1d523cf1ddab1a1793132e78c866c0c33e26ba5cc220fed7cc3f870e59d292aan,
  0x11dafe5d23e1218086a365b99fbf3d3be72f6afd7d1f72623e6b071492d1122bn,
];
export const KEY_5G: JubjubKey = [
  0x52e89296dc23c170390ee73c5f00ef2f532943fe9f7869cebf2cd7ba4585569en,
  0x58bb4d87a7f00b0af420f3f879c5e8f9d2187a0e5caf4a9cda29c3b6a63f70aen,
];
export const KEY_7G: JubjubKey = [
  0x3c493c78419c7cc5d07721405a8f736de62e21a0d9c877a44c7e8f7a53d069f0n,
  0x6a9c4646e21b0090f82894e77a4c05ea9da9580b66996c272cc133e42099381fn,
];
export const KEY_11G: JubjubKey = [
  0x2456b44ce4d259a923ca6786f5cc79154f13317bb2b59a2e9156037daca9f604n,
  0x12c49b6a863295c8697d153bea9ba9923d2f812c5211cae487a72ae19a000b41n,
];
/** On the curve and outside the prime-order subgroup: 7*G plus a point of order 8. */
export const KEY_MIXED_ORDER: JubjubKey = [
  0x0afc4e2140fd225bef3c49f38e9df7d1abb25bd8985898518eba5c1450b98646n,
  0x32df6d2a933480e7ff36cdee3a8437a286bcdb514191288e98e84a439b60c27an,
];
/** The identity: on the curve, and no key. */
export const KEY_IDENTITY: JubjubKey = [1n, 0n];

/** StatementHashVerifier's proof of a statement: the hash of its packed words. */
export function proofOf(statement: readonly string[]): string {
  return ethers.keccak256(ethers.concat([...statement]));
}

/** StatementHashVerifier's proof of the compliance_key statement [x, y]. */
export function keyProof([x, y]: JubjubKey): string {
  return proofOf([ethers.toBeHex(x, 32), ethers.toBeHex(y, 32)]);
}

/** The last two InitParams fields for a pool that starts with `key`: a fresh StatementHashVerifier and its proof. */
export async function keyGate(
  key: JubjubKey,
): Promise<[verifier: string, proof: string]> {
  const verifier = await (
    await ethers.getContractFactory("StatementHashVerifier")
  ).deploy();
  return [await verifier.getAddress(), keyProof(key)];
}
