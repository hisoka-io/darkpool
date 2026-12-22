import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import type { AffinePoint } from "../../note/grumpkin.js";

interface PointHex {
  x: string;
  y: string;
}

export interface BaseVectors {
  field: { modulus: string };
  jubjub: {
    a: string;
    d: string;
    order: string;
    cofactor: string;
    generator: PointHex;
  };
  permutation: { in: string[]; out: string[] }[];
  sponge: { tag: string; inputs: string[]; hash: string }[];
  keystream: { tag: string; cek: string; seed: string; words: string[] }[];
  encrypt: {
    tag: string;
    cek: string;
    seed: string;
    plaintext: string[];
    ciphertext: string[];
  }[];
  fixedBase: { scalar: string; point: PointHex }[];
  ecdh: { scalar: string; point: PointHex; x: string }[];
  eighth: { point: PointHex; eighth: PointHex }[];
  offSubgroup: {
    identity: PointHex;
    order2: PointHex;
    order4: PointHex;
    order8: PointHex;
    mixed: PointHex;
    mixedBase: PointHex;
    offCurve: PointHex;
    noPointX: string;
  };
  scalarWord: {
    scalar: string;
    u: string;
    bits: string;
    second: string | null;
  }[];
  challenge: { r: PointHex; ak: PointHex; m: string; c: string; e: string }[];
  signature: {
    ask: string;
    k: string;
    m: string;
    ak: PointHex;
    r: PointHex;
    z: string;
  }[];
  nonce: { ask: string; m: string; random: string; k: string }[];
  hashToScalar: { tag: string; inputs: string[]; scalar: string }[];
}

const PATH = fileURLToPath(
  new URL("../vectors/wallet-base-bls12-381.json", import.meta.url),
);

/** Known answers from a Python model of the same formulas, tracked under src/__tests__/vectors/. */
export const BASE_VECTORS = JSON.parse(
  readFileSync(PATH, "utf8"),
) as BaseVectors;

export const point = (p: PointHex): AffinePoint => ({
  x: BigInt(p.x),
  y: BigInt(p.y),
});

export const bytes = (hex: string): Uint8Array =>
  Uint8Array.from(hex.match(/../g) ?? [], (b) => parseInt(b, 16));
