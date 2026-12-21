// SPDX-License-Identifier: Apache-2.0
// Bigint model of the Jubjub gadgets. It shares no code with the circuits or with the script that writes their table.
// A point is [x, y] = [Edwards y, Edwards x] and the identity is [1, 0]. A scalar word u stands for (2^251 + 1 + u) mod n.
// The second half names every wire of a gadget as the .sym file does, so a test can write a whole witness.
import fs from "node:fs";
import path from "node:path";
import { N, PKG, R } from "../harness";

export type Point = readonly [bigint, bigint];
/** A point of v^2 = u^3 + A u^2 + u as [u, v]. */
export type Mont = readonly [bigint, bigint];
export type Wires = Map<string, bigint>;
type Hex2 = [string, string];

/** test/vectors/jubjub.json, written by scripts/gen_jubjub_vectors.py with the curve file's own arithmetic. */
export type JubjubVectors = {
  r: string;
  n: string;
  d: string;
  mont_a: string;
  mont_scale: string;
  g: Hex2;
  torsion: Hex2[];
  subgroup: { [name: string]: Hex2 };
  eighth: { name: string; p: Hex2; eighths: Hex2[] }[];
  off_curve: Hex2[];
  g_plus_torsion: Hex2[];
  zero_word: string;
  pairs: Hex2[];
  add: { name: string; p: Hex2; q: Hex2; out: Hex2 }[];
  double: { name: string; p: Hex2; out: Hex2 }[];
  base: { name: string; u: string; scalar: string; out: Hex2 }[];
  mul: { name: string; u: string; p: Hex2; out: Hex2 }[];
};

export const VECTORS = JSON.parse(
  fs.readFileSync(path.join(PKG, "test", "vectors", "jubjub.json"), "utf8"),
) as JubjubVectors;
export const point = (h: readonly [string, string]): Point => [
  BigInt(h[0]),
  BigInt(h[1]),
];

export function mod(x: bigint, m: bigint = R): bigint {
  const y = x % m;
  return y < 0n ? y + m : y;
}

/** The inverse of x modulo the prime m, by the extended Euclidean algorithm. */
export function inverse(x: bigint, m: bigint = R): bigint {
  let [low, high] = [mod(x, m), m];
  if (low === 0n) throw new RangeError("inverse of zero");
  let [a, b] = [1n, 0n];
  while (low !== 0n) {
    const q = high / low;
    [low, high] = [high - q * low, low];
    [a, b] = [b - q * a, a];
  }
  return mod(b, m);
}

/** num / den in the field, and 0 when den is 0: the value a guarded hint of the circuits takes. */
export function ratio(num: bigint, den: bigint): bigint {
  return mod(den) === 0n ? 0n : mod(num * inverse(den));
}

/** d of -ex^2 + ey^2 = 1 + d ex^2 ey^2, by its definition -10240/10241. */
export const D = mod(-10240n * inverse(10241n));
/** A of the Montgomery form v^2 = u^3 + A u^2 + u: 2(a + d)/(a - d) with a = -1. */
export const MONT_A = mod(2n * (D - 1n) * inverse(-1n - D));
/** The square root of -(A + 2) the circuits use in ex = scale * u / v. */
export const MONT_SCALE = BigInt(VECTORS.mont_scale);
export const G: Point = point(VECTORS.g);
export const IDENTITY: Point = [1n, 0n];
export const OFFSET = (1n << 251n) + 1n;
export const WORD_LIMIT = 1n << 252n;

export function onCurve([ey, ex]: Point): boolean {
  const xx = mod(ex * ex);
  const yy = mod(ey * ey);
  return mod(yy - xx - 1n - D * xx * yy) === 0n;
}

/** The complete twisted Edwards addition law with a = -1. */
export function edAdd([ey1, ex1]: Point, [ey2, ex2]: Point): Point {
  const k = mod(D * mod(ex1 * ex2) * mod(ey1 * ey2));
  return [
    mod((ey1 * ey2 + ex1 * ex2) * inverse(1n - k)),
    mod((ex1 * ey2 + ey1 * ex2) * inverse(1n + k)),
  ];
}

export const edNeg = ([ey, ex]: Point): Point => [ey, mod(-ex)];
export const same = (p: Point, q: Point): boolean =>
  p[0] === q[0] && p[1] === q[1];

/** [k]p by double and add from the top bit, k >= 0. */
export function edMul(k: bigint, p: Point): Point {
  if (k < 0n) throw new RangeError("edMul takes a non-negative scalar");
  let acc: Point = IDENTITY;
  for (const bit of k.toString(2)) {
    acc = edAdd(acc, acc);
    if (bit === "1") acc = edAdd(acc, p);
  }
  return acc;
}

/** The scalar a word stands for. */
export const wordScalar = (u: bigint): bigint => (OFFSET + u) % N;

/** Every 252-bit word of the scalar s: one, or two that differ by n. */
export function scalarWords(s: bigint): bigint[] {
  let k = mod(s, N);
  if (k < OFFSET) k += N;
  const words = [k - OFFSET];
  if (words[0] + N < WORD_LIMIT) words.push(words[0] + N);
  return words;
}

export function toMont([ey, ex]: Point): Mont {
  const u = mod((1n + ey) * inverse(1n - ey));
  return [u, mod(MONT_SCALE * u * inverse(ex))];
}

export function fromMont([u, v]: Mont): Point {
  return [mod((u - 1n) * inverse(u + 1n)), mod(MONT_SCALE * u * inverse(v))];
}

export function onMont([u, v]: Mont): boolean {
  return mod(v * v - u * u * u - MONT_A * u * u - u) === 0n;
}

const WINDOWS = 84;

/** The table of ScalarBaseG rebuilt from G: rows 0 to 82 are [(2w - 7) 8^j]H as [u, v], row 83 adds [2^253 + 1]H and is [ey, ex]. */
export function baseTable(): (readonly [bigint, bigint])[][] {
  const half = edMul((N + 1n) / 2n, G);
  const fold = edMul(mod((1n << 253n) + 1n, N), half);
  const table: (readonly [bigint, bigint])[][] = [];
  let base = half;
  for (let j = 0; j < WINDOWS; j++) {
    const two = edAdd(base, base);
    const odd: Point[] = [base];
    for (let k = 1; k < 4; k++) odd.push(edAdd(odd[k - 1], two));
    const row: (readonly [bigint, bigint])[] = [];
    for (let w = 0; w < 8; w++) {
      const digit = 2 * w - 7;
      const multiple =
        digit > 0 ? odd[(digit - 1) / 2] : edNeg(odd[(-digit - 1) / 2]);
      row.push(j < WINDOWS - 1 ? toMont(multiple) : edAdd(multiple, fold));
    }
    table.push(row);
    const four = edAdd(two, two);
    base = edAdd(four, four);
  }
  return table;
}

function put(w: Wires, name: string, p: readonly [bigint, bigint]): void {
  w.set(`${name}[0]`, p[0]);
  w.set(`${name}[1]`, p[1]);
}

/** Wires of an EdDouble at `at`, solved from its constraints; p need not be on the curve. */
export function doubleWires(w: Wires, at: string, [ey, ex]: Point): Point {
  const sq = mod((ex + ey) * (ex + ey));
  const xx = mod(ex * ex);
  const yy = mod(ey * ey);
  const out: Point = [
    ratio(xx + yy, 2n - yy + xx),
    ratio(sq - xx - yy, yy - xx),
  ];
  w.set(`${at}.sq`, sq).set(`${at}.xx`, xx).set(`${at}.yy`, yy);
  put(w, `${at}.out`, out);
  return out;
}

/** Wires of an EdAdd at `at`, solved from its constraints. */
export function addWires(
  w: Wires,
  at: string,
  [ey1, ex1]: Point,
  [ey2, ex2]: Point,
): Point {
  const cross = mod((ex1 + ey1) * (ex2 + ey2));
  const a = mod(ex1 * ey2);
  const b = mod(ey1 * ex2);
  const c = mod(D * a * b);
  const out: Point = [ratio(cross - a - b, 1n - c), ratio(a + b, 1n + c)];
  w.set(`${at}.cross`, cross)
    .set(`${at}.a`, a)
    .set(`${at}.b`, b)
    .set(`${at}.c`, c);
  put(w, `${at}.out`, out);
  return out;
}

/** Wires of an EdTimesEight at `at`; returns its output. */
export function timesEightWires(w: Wires, at: string, p: Point): Point {
  w.set(`${at}.on.xx`, mod(p[1] * p[1])).set(`${at}.on.yy`, mod(p[0] * p[0]));
  let cur = p;
  for (let i = 0; i < 3; i++) cur = doubleWires(w, `${at}.dbl[${i}]`, cur);
  return cur;
}

/** The witness a prover would try for SubgroupPoint(p, eighth): every wire that follows from eighth, and the best inverse. */
export function subgroupWires(p: Point, eighth: Point): Wires {
  const w: Wires = new Map();
  put(w, "main.p", p);
  put(w, "main.eighth", eighth);
  timesEightWires(w, "main.oct", eighth);
  w.set("main.nz.inv", ratio(1n, p[1]));
  return w;
}

/** The same for GatedSubgroupPoint. */
export function gatedWires(enable: bigint, p: Point, eighth: Point): Wires {
  const w: Wires = new Map();
  w.set("main.enable", enable);
  put(w, "main.p", p);
  put(w, "main.eighth", eighth);
  timesEightWires(w, "main.oct", eighth);
  w.set("main.inv", ratio(enable, p[1]));
  return w;
}

export type BaseStep = { a: Mont; b: Mont; lam: bigint; out: Mont };
/** Adds `shift` to the chord slope of the incomplete addition of window `window` (1 to 82). */
export type BaseTamper = { window: number; shift: bigint };

/** Every wire of ScalarBaseG(u) from its table entries on, with one slope shifted when asked and all later wires following from it. */
export function baseWires(
  table: (readonly [bigint, bigint])[][],
  u: bigint,
  tamper?: BaseTamper,
): { wires: Wires; steps: BaseStep[]; out: Point } {
  const w: Wires = new Map();
  const entry = (j: number): readonly [bigint, bigint] =>
    table[j][Number((u >> BigInt(3 * j)) & 7n)];
  const steps: BaseStep[] = [];
  for (let j = 0; j < WINDOWS; j++) put(w, `main.win[${j}].out`, entry(j));
  let acc: Mont = entry(0);
  for (let j = 1; j < WINDOWS - 1; j++) {
    const a = acc;
    const b = entry(j);
    const lam = mod(
      ratio(b[1] - a[1], b[0] - a[0]) +
        (tamper?.window === j ? tamper.shift : 0n),
    );
    const u3 = mod(lam * lam - MONT_A - a[0] - b[0]);
    acc = [u3, mod(lam * (a[0] - u3) - a[1])];
    w.set(`main.acc[${j - 1}].lam`, lam);
    put(w, `main.acc[${j - 1}].out`, acc);
    steps.push({ a, b, lam, out: acc });
  }
  const low: Point = [
    ratio(acc[0] - 1n, acc[0] + 1n),
    ratio(MONT_SCALE * acc[0], acc[1]),
  ];
  put(w, "main.low.out", low);
  const out = addWires(w, "main.sum", low, entry(WINDOWS - 1));
  put(w, "main.out", out);
  return { wires: w, steps, out };
}

export type MulStep = {
  a: Mont;
  q: Mont;
  l1: bigint;
  ur: bigint;
  l2: bigint;
  out: Mont;
};
/** Adds `shift` to one slope of the ladder: the first doubling, or the first or second chord of step `step` (0 to 249). */
export type MulTamper = { at: "start" } | { at: "l1" | "l2"; step: number };

/** Every wire of ScalarMul(u, p), with one slope shifted by `shift` when asked and all later wires following from it. */
export function mulWires(
  u: bigint,
  p: Point,
  tamper?: MulTamper,
  shift: bigint = 1n,
): { wires: Wires; steps: MulStep[]; out: Point } {
  const w: Wires = new Map();
  const bit = (i: number): bigint => (u >> BigInt(i)) & 1n;
  const [ey, ex] = p;
  const baseU = ratio(1n + ey, 1n - ey);
  const base: Mont = [baseU, ratio(MONT_SCALE * baseU, ex)];
  put(w, "main.base.out", base);
  const uu = mod(base[0] * base[0]);
  const lam = mod(
    ratio(3n * uu + 2n * MONT_A * base[0] + 1n, 2n * base[1]) +
      (tamper?.at === "start" ? shift : 0n),
  );
  const startU = mod(lam * lam - MONT_A - 2n * base[0]);
  let acc: Mont = [startU, mod(lam * (base[0] - startU) - base[1])];
  w.set("main.start.uu", uu).set("main.start.lam", lam);
  put(w, "main.start.out", acc);
  const steps: MulStep[] = [];
  for (let i = 0; i < 250; i++) {
    const a = acc;
    const q: Mont = [base[0], mod((2n * bit(251 - i) - 1n) * base[1])];
    const hit =
      tamper !== undefined && tamper.at !== "start" && tamper.step === i
        ? tamper.at
        : "";
    const l1 = mod(
      ratio(a[1] - q[1], a[0] - q[0]) + (hit === "l1" ? shift : 0n),
    );
    const ur = mod(l1 * l1 - MONT_A - a[0] - q[0]);
    const l2 = mod(
      ratio(2n * a[1], a[0] - ur) - l1 + (hit === "l2" ? shift : 0n),
    );
    const us = mod(l2 * l2 - MONT_A - ur - a[0]);
    acc = [us, mod(l2 * (a[0] - us) - a[1])];
    w.set(`main.vq[${i}]`, q[1])
      .set(`main.step[${i}].l1`, l1)
      .set(`main.step[${i}].ur`, ur)
      .set(`main.step[${i}].l2`, l2);
    put(w, `main.step[${i}].out`, acc);
    steps.push({ a, q, l1, ur, l2, out: acc });
  }
  const high: Point = [
    ratio(acc[0] - 1n, acc[0] + 1n),
    ratio(MONT_SCALE * acc[0], acc[1]),
  ];
  put(w, "main.high.out", high);
  const twice = doubleWires(w, "main.twice", high);
  const signedEx = mod((2n * bit(1) - 1n) * ex);
  w.set("main.signed_ex", signedEx);
  const odd = addWires(w, "main.odd", twice, [ey, signedEx]);
  const last: Point = [mod(bit(0) * (ey - 1n) + 1n), mod(bit(0) * ex)];
  put(w, "main.last", last);
  const out = addWires(w, "main.sum", odd, last);
  put(w, "main.out", out);
  return { wires: w, steps, out };
}
