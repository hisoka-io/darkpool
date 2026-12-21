// SPDX-License-Identifier: Apache-2.0

export const TWO_64 = 1n << 64n;
export const RULE_WORDS = 8;
export const KIND_TIMELOCK = 1n;

/** TIMELOCK words [T_abs, delta, 0, 0, 0, 0, 0, 0]. */
export function timelock(tAbs: bigint, delta: bigint): bigint[] {
  return [tAbs, delta, 0n, 0n, 0n, 0n, 0n, 0n];
}

/** True when the words are a TIMELOCK word list: T_abs and delta below 2^64, every later word zero. */
export function timelockWords(words: readonly bigint[]): boolean {
  if (words.length !== RULE_WORDS)
    throw new RangeError(`a rule has ${RULE_WORDS} words, got ${words.length}`);
  if (words.some((w) => w < 0n))
    throw new RangeError("rule words are integers at or above 0");
  return (
    words[0] < TWO_64 &&
    words[1] < TWO_64 &&
    words.slice(2).every((w) => w === 0n)
  );
}

/**
 * True when a TIMELOCK rule is open: now has reached T_abs and, for a non-zero delta, the root is stamped and at
 * least delta old. Integer arithmetic; now and rootTime must be below 2^64, as the circuit's caller guarantees.
 */
export function timelockOpen(
  words: readonly bigint[],
  now: bigint,
  rootTime: bigint,
): boolean {
  for (const [name, t] of [
    ["now", now],
    ["root time", rootTime],
  ] as const) {
    if (t < 0n || t >= TWO_64)
      throw new RangeError(`${name} ${t} is outside [0, 2^64)`);
  }
  if (!timelockWords(words)) return false;
  if (now < words[0]) return false;
  if (words[1] === 0n) return true;
  return rootTime !== 0n && now >= rootTime + words[1];
}
