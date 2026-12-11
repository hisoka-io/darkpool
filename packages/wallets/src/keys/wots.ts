import { getBytes, keccak256 } from "ethers";
import { FR_MODULUS } from "../note/grumpkin.js";

/**
 * WOTS+ one-time signatures with n = 32 bytes, w = 16, len1 = 64, len2 = 3, len = 67: the chain, base-w and checksum
 * steps of FIPS 205 (SLH-DSA) section 5 and RFC 8391 section 3.1, with keccak256 as the tweakable hash:
 * `F(seed, adrs, x) = keccak256(seed || adrs || x)`, `adrs = key * 2^16 + chain * 2^8 + step`, and
 * `T_len(seed, tops) = keccak256(seed || PK_ADRS + key * 2^40 || tops)`. Chain secrets are
 * `keccak256(skSeed || pubSeed || key || chain)`. `key` separates the one-time keys of one address. Each word is a
 * 32-byte big-endian slot, as Solidity's `abi.encode` lays it out, so the exit contract recomputes every value here.
 */

export class WotsError extends Error {
  constructor(message: string) {
    super(`wots: ${message}`);
    this.name = "WotsError";
  }
}

export const WOTS_LEN = 67;
const MESSAGE_DIGITS = 64;
const CHAIN_TOP = 15;
const WORD = 32;
const PK_ADRS = 0x0100000000n;
/** One address holds four one-time keys under one root, so its payout can be bound and re-bound three times. */
export const WOTS_KEYS_PER_ADDRESS = 4;

const UINT256_MAX = (1n << 256n) - 1n;

function put(buf: Uint8Array, slot: number, v: bigint): void {
  if (v < 0n || v > UINT256_MAX)
    throw new WotsError(`word 0x${v.toString(16)} does not fit 32 bytes`);
  let x = v;
  for (let i = WORD - 1; i >= 0; i--) {
    buf[slot * WORD + i] = Number(x & 0xffn);
    x >>= 8n;
  }
}

function putBytes(buf: Uint8Array, slot: number, b: Uint8Array): void {
  buf.set(b, slot * WORD);
}

function hashBytes(buf: Uint8Array): Uint8Array {
  return getBytes(keccak256(buf));
}

const word = (b: Uint8Array): bigint => BigInt(`0x${toHex(b)}`);

function toHex(b: Uint8Array): string {
  let s = "";
  for (const x of b) s += x.toString(16).padStart(2, "0");
  return s;
}

function checkKey(key: number): void {
  if (!Number.isInteger(key) || key < 0 || key >= WOTS_KEYS_PER_ADDRESS)
    throw new WotsError(
      `one-time key ${key} is outside 0..${WOTS_KEYS_PER_ADDRESS - 1}`,
    );
}

/** The 67 base-16 digits FIPS 205 signs for a 32-byte digest: 64 message digits, then 3 checksum digits. */
export function wotsDigits(digest: bigint): number[] {
  if (digest < 0n || digest > UINT256_MAX)
    throw new WotsError("a digest is 32 bytes");
  const out: number[] = [];
  let csum = 0n;
  for (let i = 0; i < MESSAGE_DIGITS; i++) {
    const d = (digest >> BigInt(252 - 4 * i)) & 0xfn;
    out.push(Number(d));
    csum += 15n - d;
  }
  csum <<= 4n;
  for (let i = 0; i < 3; i++)
    out.push(Number((csum >> BigInt(12 - 4 * i)) & 0xfn));
  return out;
}

class Chains {
  readonly #step = new Uint8Array(3 * WORD);
  readonly #secret = new Uint8Array(4 * WORD);

  constructor(
    skSeed: bigint,
    readonly pubSeed: bigint,
    readonly key: number,
  ) {
    put(this.#step, 0, pubSeed);
    put(this.#secret, 0, skSeed);
    put(this.#secret, 1, pubSeed);
    put(this.#secret, 2, BigInt(key));
  }

  start(chain: number): Uint8Array {
    put(this.#secret, 3, BigInt(chain));
    return hashBytes(this.#secret);
  }

  /** Steps `x` along chain `chain` from position `from` to `to`. */
  walk(chain: number, x: Uint8Array, from: number, to: number): Uint8Array {
    let v = x;
    for (let step = from; step < to; step++) {
      put(
        this.#step,
        1,
        (BigInt(this.key) << 16n) | (BigInt(chain) << 8n) | BigInt(step),
      );
      putBytes(this.#step, 2, v);
      v = hashBytes(this.#step);
    }
    return v;
  }
}

function compress(pubSeed: bigint, key: number, tops: Uint8Array[]): bigint {
  const buf = new Uint8Array((2 + WOTS_LEN) * WORD);
  put(buf, 0, pubSeed);
  put(buf, 1, PK_ADRS | (BigInt(key) << 40n));
  tops.forEach((t, i) => putBytes(buf, 2 + i, t));
  return word(hashBytes(buf));
}

/** The public key of one-time key `key`: every chain walked to its top, compressed by `T_len`. */
export function wotsPublicKey(
  skSeed: bigint,
  pubSeed: bigint,
  key: number,
): bigint {
  checkKey(key);
  const c = new Chains(skSeed, pubSeed, key);
  const tops: Uint8Array[] = [];
  for (let i = 0; i < WOTS_LEN; i++)
    tops.push(c.walk(i, c.start(i), 0, CHAIN_TOP));
  return compress(pubSeed, key, tops);
}

/** Signs `digest` with one-time key `key`. A key signs one message in its life: a second message under the same key
 *  reveals lower chain positions and lets a forger sign digests it never saw. */
export function wotsSign(
  skSeed: bigint,
  pubSeed: bigint,
  key: number,
  digest: bigint,
): bigint[] {
  checkKey(key);
  const c = new Chains(skSeed, pubSeed, key);
  return wotsDigits(digest).map((d, i) => word(c.walk(i, c.start(i), 0, d)));
}

/** The public key a signature over `digest` recovers: what the exit contract computes before it folds the key path. */
export function wotsRecover(
  pubSeed: bigint,
  key: number,
  digest: bigint,
  signature: readonly bigint[],
): bigint {
  checkKey(key);
  if (signature.length !== WOTS_LEN)
    throw new WotsError(
      `a signature has ${WOTS_LEN} words, got ${signature.length}`,
    );
  const c = new Chains(0n, pubSeed, key);
  const tops = wotsDigits(digest).map((d, i) => {
    const x = new Uint8Array(WORD);
    put(x, 0, signature[i]);
    return c.walk(i, x, d, CHAIN_TOP);
  });
  return compress(pubSeed, key, tops);
}

function pair(a: bigint, b: bigint): bigint {
  const buf = new Uint8Array(2 * WORD);
  put(buf, 0, a);
  put(buf, 1, b);
  return word(hashBytes(buf));
}

/** `keccak(keccak(pk0, pk1), keccak(pk2, pk3))`, the root the address's `rk_d` reduces. */
export function wotsKeyRoot(publicKeys: readonly bigint[]): bigint {
  if (publicKeys.length !== WOTS_KEYS_PER_ADDRESS)
    throw new WotsError(
      `a key root folds ${WOTS_KEYS_PER_ADDRESS} public keys, got ${publicKeys.length}`,
    );
  return pair(
    pair(publicKeys[0], publicKeys[1]),
    pair(publicKeys[2], publicKeys[3]),
  );
}

/** The two siblings that fold public key `key` to the key root. */
export function wotsKeyPath(
  publicKeys: readonly bigint[],
  key: number,
): [bigint, bigint] {
  checkKey(key);
  if (publicKeys.length !== WOTS_KEYS_PER_ADDRESS)
    throw new WotsError(
      `a key path reads ${WOTS_KEYS_PER_ADDRESS} public keys, got ${publicKeys.length}`,
    );
  return [
    publicKeys[key ^ 1],
    key < 2
      ? pair(publicKeys[2], publicKeys[3])
      : pair(publicKeys[0], publicKeys[1]),
  ];
}

/** The key root reduced mod p: the field word the owner's recovery tag absorbs. */
export function recoveryKeyOfRoot(root: bigint): bigint {
  return root % FR_MODULUS;
}
