import type { ExtPointType } from "@noble/curves/abstract/edwards";
import { invert } from "@noble/curves/abstract/modular";
import { jubjub } from "@noble/curves/jubjub";
import { poseidon2Hash } from "../crypto/Poseidon.js";
import { Fr } from "../crypto/fields.js";
import { SCHNORR_DOMAIN } from "./tags.js";
import { taggedHash } from "./sponge.js";

// Jubjub, the twisted Edwards curve -ex^2 + ey^2 = 1 + d ex^2 ey^2 over BLS12-381 Fr, of order 8 * L with L prime.
// A point is stored as (x, y) = (ey, ex): x is the coordinate negation leaves alone, and the identity is (1, 0).
export const FR_MODULUS = Fr.MODULUS;
export const GRUMPKIN_ORDER = jubjub.CURVE.n;

export interface AffinePoint {
  x: bigint;
  y: bigint;
}

export class GrumpkinError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "GrumpkinError";
  }
}

const Point = jubjub.ExtendedPoint;
const L = GRUMPKIN_ORDER;
const EIGHTH = invert(jubjub.CURVE.h, L);
const TWO_POW_251 = 1n << 251n;
const WORD_BITS = 252;
const WORD_MASK = (1n << BigInt(WORD_BITS)) - 1n;

function mod(a: bigint, m: bigint): bigint {
  const r = a % m;
  return r < 0n ? r + m : r;
}

const hex = (p: AffinePoint): string =>
  `(0x${p.x.toString(16)}, 0x${p.y.toString(16)})`;

export function isOnCurve(p: AffinePoint): boolean {
  if (p.x < 0n || p.x >= FR_MODULUS || p.y < 0n || p.y >= FR_MODULUS)
    return false;
  const { a, d } = jubjub.CURVE;
  const ex2 = (p.y * p.y) % FR_MODULUS;
  const ey2 = (p.x * p.x) % FR_MODULUS;
  return mod(a * ex2 + ey2 - 1n - d * ex2 * ey2, FR_MODULUS) === 0n;
}

function isIdentity(p: AffinePoint): boolean {
  return p.x === 1n && p.y === 0n;
}

function toProjective(p: AffinePoint): ExtPointType {
  return Point.fromAffine({ x: p.y, y: p.x });
}

function toAffine(p: ExtPointType): AffinePoint {
  const { x, y } = p.toAffine();
  return { x: y, y: x };
}

function nonIdentity(p: ExtPointType): AffinePoint {
  if (p.equals(Point.ZERO))
    throw new GrumpkinError("point arithmetic reached the identity");
  return toAffine(p);
}

function assertOnCurve(p: AffinePoint, role: string): void {
  if (!isOnCurve(p))
    throw new GrumpkinError(`${role} ${hex(p)} is not on Jubjub`);
}

export function isInSubgroup(p: AffinePoint): boolean {
  return isOnCurve(p) && toProjective(p).isTorsionFree();
}

interface CheckedKey {
  readonly point: ExtPointType;
  multiplications: number;
}

// Points that passed the key check, by exact coordinates, least recently used first. No scalar is ever kept.
const checkedKeys = new Map<string, CheckedKey>();
const MAX_CHECKED_KEYS = 64;
// A point multiplied this often gets noble's signed-window table; `multiply` stays its constant-time path either way.
const TABLE_AFTER_MULTIPLICATIONS = 3;
const TABLE_WINDOW_BITS = 4;

function checkKey(p: AffinePoint): CheckedKey | string {
  const id = hex(p);
  let key = checkedKeys.get(id);
  if (key === undefined) {
    if (!isOnCurve(p)) return "is not on Jubjub";
    if (isIdentity(p)) return "is the identity";
    const point = toProjective(p);
    if (!point.isTorsionFree()) return "is outside the prime-order subgroup";
    key = { point, multiplications: 0 };
    for (const oldest of checkedKeys.keys()) {
      if (checkedKeys.size < MAX_CHECKED_KEYS) break;
      checkedKeys.delete(oldest);
    }
  } else checkedKeys.delete(id);
  checkedKeys.set(id, key);
  return key;
}

function checkedKey(p: AffinePoint, role: string): CheckedKey {
  const key = checkKey(p);
  if (typeof key === "string")
    throw new GrumpkinError(`${role} ${hex(p)} ${key}`);
  return key;
}

export function isValidKey(p: AffinePoint): boolean {
  return typeof checkKey(p) !== "string";
}

export function assertValidKey(p: AffinePoint, role: string): void {
  checkedKey(p, role);
}

export const assertValidPoint = assertValidKey;

// L, 2L, ... 8L are below r and act as zero.
function residue(s: bigint, role: string): bigint {
  if (s < 0n || s >= FR_MODULUS)
    throw new GrumpkinError(`${role} must be an element of BLS12-381 Fr`);
  const k = s % L;
  if (k === 0n)
    throw new GrumpkinError(`${role} is zero modulo the group order`);
  return k;
}

// The key with this x and the root Fr.sqrt returns. Either root works wherever only x is read (ECDH, a discovery
// tag, NK.x in an owner). Refuses an x of r or more, which would name the same point as x - r.
export async function pointFromX(x: bigint): Promise<AffinePoint> {
  if (x < 0n || x >= FR_MODULUS)
    throw new GrumpkinError(`x = 0x${x.toString(16)} is not below r`);
  const { a, d, Fp } = jubjub.CURVE;
  const ey2 = Fp.sqr(x);
  // a is a square and d is not, so a - d ey^2 has no zero.
  const ex2 = Fp.div(Fp.sub(1n, ey2), Fp.sub(a, Fp.mul(d, ey2)));
  const ex = await new Fr(ex2).sqrt();
  if (ex === null)
    throw new GrumpkinError(
      `x = 0x${x.toString(16)} is not the x of a Jubjub point`,
    );
  const p = { x, y: ex.toBigInt() };
  assertValidKey(p, `the point with x = 0x${x.toString(16)}`);
  return p;
}

export function negate(p: AffinePoint): AffinePoint {
  return { x: p.x, y: mod(-p.y, FR_MODULUS) };
}

export const GENERATOR: AffinePoint = toAffine(Point.BASE);

export async function fixedBase(s: bigint): Promise<AffinePoint> {
  return toAffine(Point.BASE.multiply(residue(s, "scalar")));
}

export async function mul(p: AffinePoint, s: bigint): Promise<AffinePoint> {
  const key = checkedKey(p, "point");
  key.multiplications++;
  if (key.multiplications === TABLE_AFTER_MULTIPLICATIONS)
    jubjub.utils.precompute(TABLE_WINDOW_BITS, key.point);
  return toAffine(key.point.multiply(residue(s, "scalar")));
}

// (s * -P).x == (s * P).x, so the result does not depend on the sign of p.y.
export async function ecdhX(s: bigint, p: AffinePoint): Promise<bigint> {
  return (await mul(p, s)).x;
}

export async function add(
  a: AffinePoint,
  b: AffinePoint,
): Promise<AffinePoint> {
  assertOnCurve(a, "addend");
  assertOnCurve(b, "addend");
  return nonIdentity(toProjective(a).add(toProjective(b)));
}

export function eighthPoint(p: AffinePoint): AffinePoint {
  return toAffine(checkedKey(p, "point").point.multiply(EIGHTH));
}

export interface ScalarWord {
  u: bigint;
  // 252 bits of u, lowest first.
  bits: number[];
}

export function scalarWord(s: bigint): ScalarWord {
  const u = mod(s - TWO_POW_251 - 1n, L);
  const bits = Array.from({ length: WORD_BITS }, (_, i) =>
    Number((u >> BigInt(i)) & 1n),
  );
  return { u, bits };
}

// MUST match the circuits' challenge: the low 252 bits of c, offset by 2^251 + 1.
export async function challenge(
  r: AffinePoint,
  ak: AffinePoint,
  m: bigint,
): Promise<bigint> {
  const c = await poseidon2Hash([
    new Fr(SCHNORR_DOMAIN),
    new Fr(r.x),
    new Fr(r.y),
    new Fr(ak.x),
    new Fr(ak.y),
    new Fr(m),
  ]);
  return (TWO_POW_251 + 1n + (c.toBigInt() & WORD_MASK)) % L;
}

export interface SchnorrSignature {
  r: AffinePoint;
  z: bigint;
}

export class SignatureRangeError extends Error {
  constructor() {
    super(
      "signature z is zero modulo the group order; sign again with a fresh nonce",
    );
    this.name = "SignatureRangeError";
  }
}

export async function schnorrSign(
  ask: bigint,
  k: bigint,
  m: bigint,
): Promise<SchnorrSignature> {
  const sk = residue(ask, "authority secret");
  const nonce = residue(k, "signing nonce");
  if (m < 0n || m >= FR_MODULUS)
    throw new GrumpkinError(
      "signed message must be an element of BLS12-381 Fr",
    );
  const ak = await fixedBase(sk);
  const r = await fixedBase(nonce);
  const e = await challenge(r, ak, m);
  const z = (nonce + e * sk) % L;
  if (z === 0n) throw new SignatureRangeError();
  return { r, z };
}

export async function schnorrVerify(
  ak: AffinePoint,
  sig: SchnorrSignature,
  m: bigint,
): Promise<boolean> {
  if (
    !isValidKey(ak) ||
    !isOnCurve(sig.r) ||
    isIdentity(sig.r) ||
    sig.z <= 0n ||
    sig.z >= L
  )
    return false;
  const e = await challenge(sig.r, ak, m);
  const zg = Point.BASE.multiply(sig.z);
  const expected = e === 0n ? zg : zg.subtract(toProjective(ak).multiply(e));
  return expected.equals(toProjective(sig.r));
}

// Capacity-word tag of the hedged nonce, the top 8 bytes of keccak256("hisoka.howl.schnorr.nonce"). Off-circuit only.
export const SCHNORR_NONCE_TAG = 0xa0e56e83f9b58007n;
const NONCE_ATTEMPTS = 8;
const TWO_POW_128 = 1n << 128n;

// A tagged hash reduced to a scalar mod L. The two outputs form a uniform integer below r^2, so the bias after
// reduction stays below 2^-250. Every input must be an element of BLS12-381 Fr.
export async function hashToGrumpkinScalar(
  tag: bigint,
  inputs: readonly bigint[],
): Promise<bigint> {
  const words = inputs.map((v) => new Fr(v));
  const high = (await taggedHash(tag, [...words, new Fr(0n)])).toBigInt();
  const low = (await taggedHash(tag, [...words, new Fr(1n)])).toBigInt();
  return (high * FR_MODULUS + low) % L;
}

// Hedged nonce after BIP-340: k = H(rand, ask, m) mod L stays secret and message-bound when the RNG fails or repeats.
export async function hedgedNonce(
  ask: bigint,
  m: bigint,
  random32: Uint8Array,
): Promise<bigint> {
  const sk = residue(ask, "authority secret");
  if (m < 0n || m >= FR_MODULUS)
    throw new GrumpkinError(
      "signed message must be an element of BLS12-381 Fr",
    );
  if (random32.length !== 32)
    throw new GrumpkinError(
      `nonce randomness is ${random32.length} bytes, expected 32`,
    );
  let r = 0n;
  for (const b of random32) r = (r << 8n) | BigInt(b);
  const k = await hashToGrumpkinScalar(SCHNORR_NONCE_TAG, [
    r / TWO_POW_128,
    r % TWO_POW_128,
    sk,
    m,
  ]);
  if (k === 0n)
    throw new GrumpkinError("nonce derivation reached zero; sign again");
  return k;
}

function freshRandom32(): Uint8Array {
  const bytes = new Uint8Array(32);
  globalThis.crypto.getRandomValues(bytes);
  return bytes;
}

export async function schnorrSignHedged(
  ask: bigint,
  m: bigint,
  random: () => Uint8Array = freshRandom32,
): Promise<SchnorrSignature> {
  for (let attempt = 0; attempt < NONCE_ATTEMPTS; attempt++) {
    try {
      return await schnorrSign(ask, await hedgedNonce(ask, m, random()), m);
    } catch (e) {
      if (!(e instanceof SignatureRangeError)) throw e;
    }
  }
  throw new GrumpkinError(
    `${NONCE_ATTEMPTS} hedged nonces each gave z = 0; sign again`,
  );
}
