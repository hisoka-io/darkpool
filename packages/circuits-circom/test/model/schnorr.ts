// SPDX-License-Identifier: Apache-2.0
import fs from "node:fs";
import { fileURLToPath } from "node:url";

/** A curve point in statement order: [x, y] = [Edwards y, Edwards x]. */
export type Point = readonly [bigint, bigint];

/** BLS12-381 scalar field order. */
export const R =
  0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001n;
/** Jubjub prime subgroup order. */
export const N =
  0x0e7db4ea6533afa906673b0101343b00a6682093ccc81082d0970e5ed6f72cb7n;
/** Jubjub d in -ex^2 + ey^2 = 1 + d ex^2 ey^2. */
export const D =
  0x2a9318e74bfa2b48f5fd9207e6bd7fd4292d7f6d37579d2601065fd6d6343eb1n;
export const G: Point = [
  0x1d523cf1ddab1a1793132e78c866c0c33e26ba5cc220fed7cc3f870e59d292aan,
  0x11dafe5d23e1218086a365b99fbf3d3be72f6afd7d1f72623e6b071492d1122bn,
];
export const IDENTITY: Point = [1n, 0n];
export const SCHNORR_DOMAIN =
  0x1aed2865f0df5d7c4317dd156de4b3a2a106b6068226a33f8a762d135fd0e932n;
/** A scalar word u stands for (OFFSET + u) mod N. */
export const OFFSET = (1n << 251n) + 1n;
export const WORD_BITS = 252;
export const WORD_LIMIT = 1n << 252n;

const CONSTANTS_FILE = fileURLToPath(
  new URL("../../circuits/lib/gen/poseidon2_const.circom", import.meta.url),
);
const FULL_ROUNDS_HALF = 4;
const PARTIAL_ROUNDS = 56;
const ROUNDS = 2 * FULL_ROUNDS_HALF + PARTIAL_ROUNDS;

export const mod = (x: bigint, m: bigint = R): bigint => ((x % m) + m) % m;

/** The inverse of x modulo the prime m, by the extended Euclidean algorithm. */
export function inv(x: bigint, m: bigint = R): bigint {
  let [low, high] = [mod(x, m), m];
  if (low === 0n) throw new RangeError(`inverse of zero modulo ${m}`);
  let [a, b] = [1n, 0n];
  while (low !== 0n) {
    const q = high / low;
    [low, high] = [high - q * low, low];
    [a, b] = [b - q * a, a];
  }
  return mod(b, m);
}

export function onCurve(p: Point): boolean {
  const [ey, ex] = p;
  return mod(ey * ey - ex * ex - 1n - D * mod(ex * ex) * mod(ey * ey)) === 0n;
}

/** Complete twisted Edwards addition with a = -1. */
export function add(p: Point, q: Point): Point {
  const [ey1, ex1] = p;
  const [ey2, ex2] = q;
  const t = mod(D * mod(ex1 * ex2) * mod(ey1 * ey2));
  return [
    mod((ey1 * ey2 + ex1 * ex2) * inv(1n - t)),
    mod((ex1 * ey2 + ey1 * ex2) * inv(1n + t)),
  ];
}

export const neg = (p: Point): Point => [p[0], mod(-p[1])];

export function mul(s: bigint, p: Point): Point {
  if (s < 0n) throw new RangeError(`scalar ${s} is negative`);
  let acc: Point = IDENTITY;
  let base = p;
  for (let k = s; k > 0n; k >>= 1n) {
    if (k & 1n) acc = add(acc, base);
    base = add(base, base);
  }
  return acc;
}

export const samePoint = (p: Point, q: Point): boolean =>
  p[0] === q[0] && p[1] === q[1];

/** The Montgomery u of a point: (1 + ey) / (1 - ey). The identity has none. */
export const montU = (p: Point): bigint => mod((1n + p[0]) * inv(1n - p[0]));

interface Poseidon2Constants {
  readonly diag: readonly bigint[];
  readonly rc: readonly (readonly bigint[])[];
}

let constants: Poseidon2Constants | undefined;

function poseidon2Constants(): Poseidon2Constants {
  if (constants) return constants;
  const words = (
    fs.readFileSync(CONSTANTS_FILE, "utf8").match(/0x[0-9a-fA-F]+/g) ?? []
  ).map((w) => BigInt(w));
  if (words.length !== 4 + ROUNDS * 4) {
    throw new Error(
      `${CONSTANTS_FILE}: expected ${4 + ROUNDS * 4} hex constants, found ${words.length}`,
    );
  }
  const rc: bigint[][] = [];
  for (let r = 0; r < ROUNDS; r++) rc.push(words.slice(4 + 4 * r, 8 + 4 * r));
  constants = { diag: words.slice(0, 4), rc };
  return constants;
}

function external(s: readonly bigint[]): bigint[] {
  return [
    mod(5n * s[0] + 7n * s[1] + s[2] + 3n * s[3]),
    mod(4n * s[0] + 6n * s[1] + s[2] + s[3]),
    mod(s[0] + 3n * s[1] + 5n * s[2] + 7n * s[3]),
    mod(s[0] + s[1] + 4n * s[2] + 6n * s[3]),
  ];
}

function sbox(x: bigint): bigint {
  const x2 = mod(x * x);
  return mod(mod(x2 * x2) * x);
}

/** Poseidon2 for BLS12-381 Fr, t = 4: one external layer, 4 full, 56 partial, 4 full rounds. */
export function permute(state: readonly bigint[]): bigint[] {
  if (state.length !== 4)
    throw new RangeError(
      `Poseidon2 state has ${state.length} words, expected 4`,
    );
  const { diag, rc } = poseidon2Constants();
  let s = external(state);
  for (let r = 0; r < ROUNDS; r++) {
    if (r >= FULL_ROUNDS_HALF && r < FULL_ROUNDS_HALF + PARTIAL_ROUNDS) {
      s[0] = sbox(s[0] + rc[r][0]);
      const total = s[0] + s[1] + s[2] + s[3];
      s = s.map((x, i) => mod(x * diag[i] + total));
    } else {
      s = external(s.map((x, i) => sbox(x + rc[r][i])));
    }
  }
  return s;
}

/** H(tag, words): capacity word words.length * 2^64 + tag, three words absorbed per permutation, output word 0. */
export function sponge(tag: bigint, words: readonly bigint[]): bigint {
  let s = [0n, 0n, 0n, mod(BigInt(words.length) * (1n << 64n) + tag)];
  for (let i = 0; i < Math.max(words.length, 1); i += 3) {
    words.slice(i, i + 3).forEach((w, j) => {
      s[j] = mod(s[j] + w);
    });
    s = permute(s);
  }
  return s[0];
}

export function challengeHash(ak: Point, sigR: Point, m: bigint): bigint {
  return sponge(0n, [SCHNORR_DOMAIN, sigR[0], sigR[1], ak[0], ak[1], m]);
}

/** The challenge scalar of a challenge hash c below R: its low 252 bits read as a scalar word. */
export const challengeScalar = (c: bigint): bigint =>
  (OFFSET + (c % WORD_LIMIT)) % N;

/** The smallest word u with (OFFSET + u) mod N equal to s mod N. */
export function scalarWord(s: bigint): bigint {
  let k = mod(s, N);
  while (k < OFFSET) k += N;
  return k - OFFSET;
}

/** The second word of the same scalar, or null when it does not fit in 252 bits. */
export function otherWord(s: bigint): bigint | null {
  const u = scalarWord(s) + N;
  return u < WORD_LIMIT ? u : null;
}

export function bits(value: bigint, width: number): bigint[] {
  if (value < 0n || value >> BigInt(width) !== 0n)
    throw new RangeError(`${value} does not fit in ${width} bits`);
  return Array.from({ length: width }, (_, i) => (value >> BigInt(i)) & 1n);
}

export const wordBits = (u: bigint): bigint[] => bits(u, WORD_BITS);

export interface Signature {
  readonly ak: Point;
  readonly sigR: Point;
  readonly c: bigint;
  readonly e: bigint;
  readonly z: bigint;
}

/** Signs m with nonce k under a challenge scalar rule: z = k + e * sk mod N. */
export function signWith(
  sk: bigint,
  k: bigint,
  m: bigint,
  rule: (c: bigint) => bigint,
): Signature {
  const ak = mul(mod(sk, N), G);
  const sigR = mul(mod(k, N), G);
  const c = challengeHash(ak, sigR, m);
  const e = rule(c);
  return { ak, sigR, c, e, z: mod(k + e * sk, N) };
}

export const sign = (sk: bigint, k: bigint, m: bigint): Signature =>
  signWith(sk, k, m, challengeScalar);

/** The verifier's equation on a response word: sigR = [OFFSET + zWord]G - [e]ak. */
export function verify(
  ak: Point,
  sigR: Point,
  zWord: bigint,
  m: bigint,
): boolean {
  const e = challengeScalar(challengeHash(ak, sigR, m));
  return samePoint(add(mul(mod(OFFSET + zWord, N), G), neg(mul(e, ak))), sigR);
}

/** The 255 bits of c + R, the second bit pattern of c modulo R, or null when c + R needs 256 bits. */
export function aliasBits(c: bigint): bigint[] | null {
  const lifted = c + R;
  return lifted >> 255n === 0n ? bits(lifted, 255) : null;
}
