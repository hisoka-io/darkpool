// SPDX-License-Identifier: Apache-2.0
import { fromBits, mod, R, toBits } from "../harness";

/** The n little-endian bits Bits(n) must return, or undefined when x has no n-bit split. */
export function split(x: bigint, n: number): bigint[] | undefined {
  return x >= 0n && x >> BigInt(n) === 0n ? toBits(x, n) : undefined;
}

/** The 255 bits of the representative of x in [0, r). */
export function canonicalBits(x: bigint): bigint[] {
  return toBits(mod(x), 255);
}

/** The other 255-bit split of x that sums to x mod r, when x + r still fits 255 bits. */
export function aliasBits(x: bigint): bigint[] | undefined {
  return split(mod(x) + R, 255);
}

export function leConst(bits: readonly bigint[], c: bigint): boolean {
  return fromBits(bits) <= c;
}

export function isZero(x: bigint): bigint {
  return mod(x) === 0n ? 1n : 0n;
}

export function isEqual(a: bigint, b: bigint): bigint {
  return isZero(a - b);
}

export function mux(s: bigint, a: bigint, b: bigint): bigint {
  return mod(a + s * (b - a));
}

/** Integer comparison of two values that already fit the caller's bit width. */
export function greaterEq(a: bigint, b: bigint): bigint {
  return a >= b ? 1n : 0n;
}

export function inverse(x: bigint): bigint {
  let acc = 1n;
  let base = mod(x);
  for (let e = R - 2n; e > 0n; e >>= 1n) {
    if (e & 1n) acc = mod(acc * base);
    base = mod(base * base);
  }
  return acc;
}
