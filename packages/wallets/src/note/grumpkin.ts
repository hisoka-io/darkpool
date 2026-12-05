import { Grumpkin, poseidon2Hash } from "@aztec/foundation/crypto";
import { Fq, Fr, Point } from "@aztec/foundation/fields";
import { SCHNORR_DOMAIN } from "./tags.js";
import { taggedHash } from "./sponge.js";

// Grumpkin, barretenberg's curve embedded in BN254: y^2 = x^3 - 17 over Fr, prime order q = BN254 Fq.
export const FR_MODULUS = Fr.MODULUS;
export const GRUMPKIN_ORDER = Fq.MODULUS;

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

const curve = new Grumpkin();

function mod(a: bigint, m: bigint): bigint {
  const r = a % m;
  return r < 0n ? r + m : r;
}

export function isOnCurve(p: AffinePoint): boolean {
  if (p.x < 0n || p.x >= FR_MODULUS || p.y < 0n || p.y >= FR_MODULUS)
    return false;
  return mod(p.y * p.y - (p.x * p.x * p.x - 17n), FR_MODULUS) === 0n;
}

export function assertValidPoint(p: AffinePoint, role: string): void {
  if (!isOnCurve(p)) {
    throw new GrumpkinError(
      `${role} (0x${p.x.toString(16)}, 0x${p.y.toString(16)}) is not on Grumpkin`,
    );
  }
}

function assertScalar(s: bigint, role: string): void {
  if (s <= 0n || s >= FR_MODULUS) {
    throw new GrumpkinError(`${role} must be a non-zero element of BN254 Fr`);
  }
}

function toAffine(p: Point): AffinePoint {
  if (p.isInfinite)
    throw new GrumpkinError("scalar multiplication reached the identity");
  return { x: p.x.toBigInt(), y: p.y.toBigInt() };
}

function toPoint(p: AffinePoint): Point {
  return new Point(new Fr(p.x), new Fr(p.y), false);
}

// The point with this x and the root Fr.sqrt returns. Either root works wherever only x is read (ECDH, a discovery
// tag, NK.x in an owner). Refuses an x of p or more, which would name the same point as x - p.
export async function pointFromX(x: bigint): Promise<AffinePoint> {
  if (x < 0n || x >= FR_MODULUS)
    throw new GrumpkinError(`x = 0x${x.toString(16)} is not below p`);
  const rhs = mod(x * x * x - 17n, FR_MODULUS);
  const y = await new Fr(rhs).sqrt();
  if (y === null)
    throw new GrumpkinError(
      `x = 0x${x.toString(16)} is not the x of a Grumpkin point`,
    );
  return { x, y: y.toBigInt() };
}

export function negate(p: AffinePoint): AffinePoint {
  return { x: p.x, y: mod(-p.y, FR_MODULUS) };
}

export const GENERATOR: AffinePoint = toAffine(Grumpkin.generator);

export async function fixedBase(s: bigint): Promise<AffinePoint> {
  assertScalar(s, "scalar");
  return toAffine(await curve.mul(Grumpkin.generator, new Fq(s)));
}

export async function mul(p: AffinePoint, s: bigint): Promise<AffinePoint> {
  assertValidPoint(p, "point");
  assertScalar(s, "scalar");
  return toAffine(await curve.mul(toPoint(p), new Fq(s)));
}

// (s * -P).x == (s * P).x, so the result does not depend on the sign of p.y.
export async function ecdhX(s: bigint, p: AffinePoint): Promise<bigint> {
  return (await mul(p, s)).x;
}

export async function add(
  a: AffinePoint,
  b: AffinePoint,
): Promise<AffinePoint> {
  return toAffine(await curve.add(toPoint(a), toPoint(b)));
}

export async function challenge(
  r: AffinePoint,
  ak: AffinePoint,
  m: bigint,
): Promise<bigint> {
  const e = await poseidon2Hash([
    new Fr(SCHNORR_DOMAIN),
    new Fr(r.x),
    new Fr(r.y),
    new Fr(ak.x),
    new Fr(ak.y),
    new Fr(m),
  ]);
  return e.toBigInt();
}

export interface SchnorrSignature {
  r: AffinePoint;
  z: bigint;
}

export class SignatureRangeError extends Error {
  constructor() {
    super("signature z fell in [p, q); sign again with a fresh nonce");
    this.name = "SignatureRangeError";
  }
}

// Single-signer form of the FROST-GRUMPKIN-POSEIDON2-v1 signature (a 1-of-1 group): z = k + e * ask mod q.
// The circuit reads z as an Fr element, so a z in [p, q) is refused here and the caller retries with a new k.
export async function schnorrSign(
  ask: bigint,
  k: bigint,
  m: bigint,
): Promise<SchnorrSignature> {
  assertScalar(ask, "authority secret");
  assertScalar(k, "signing nonce");
  if (m < 0n || m >= FR_MODULUS)
    throw new GrumpkinError("signed message must be an element of BN254 Fr");
  const ak = await fixedBase(ask);
  const r = await fixedBase(k);
  const e = await challenge(r, ak, m);
  const z = mod(k + e * ask, GRUMPKIN_ORDER);
  if (z >= FR_MODULUS || z === 0n) throw new SignatureRangeError();
  return { r, z };
}

export async function schnorrVerify(
  ak: AffinePoint,
  sig: SchnorrSignature,
  m: bigint,
): Promise<boolean> {
  if (!isOnCurve(ak) || !isOnCurve(sig.r) || sig.z <= 0n || sig.z >= FR_MODULUS)
    return false;
  const e = await challenge(sig.r, ak, m);
  const zg = await fixedBase(sig.z);
  try {
    const rhs = e === 0n ? sig.r : await add(sig.r, await mul(ak, e));
    return zg.x === rhs.x && zg.y === rhs.y;
  } catch (err) {
    if (err instanceof GrumpkinError) return false;
    throw err;
  }
}

// Capacity-word tag of the hedged nonce, the top 8 bytes of keccak256("hisoka.howl.schnorr.nonce"). Off-circuit only.
export const SCHNORR_NONCE_TAG = 0xa0e56e83f9b58007n;
const NONCE_ATTEMPTS = 8;
const TWO_POW_128 = 1n << 128n;
const TWO_POW_254 = 1n << 254n;

// A tagged hash reduced to a Grumpkin scalar. Wide reduction (two 254-bit outputs, then mod q) keeps the bias below
// 2^-250. Every input must be an element of BN254 Fr.
export async function hashToGrumpkinScalar(
  tag: bigint,
  inputs: readonly bigint[],
): Promise<bigint> {
  const words = inputs.map((v) => new Fr(v));
  const high = (await taggedHash(tag, [...words, new Fr(0n)])).toBigInt();
  const low = (await taggedHash(tag, [...words, new Fr(1n)])).toBigInt();
  return (high * TWO_POW_254 + low) % GRUMPKIN_ORDER;
}

// Hedged nonce, after BIP-340's nonce derivation: k = H(rand, ask, m) mod q with 32 fresh random bytes. With a sound
// RNG k is uniform; with a failed or repeated RNG k is still a secret function of the key and the message, so two
// messages never share a nonce and the signing key is never solved from two signatures.
export async function hedgedNonce(
  ask: bigint,
  m: bigint,
  random32: Uint8Array,
): Promise<bigint> {
  assertScalar(ask, "authority secret");
  if (m < 0n || m >= FR_MODULUS)
    throw new GrumpkinError("signed message must be an element of BN254 Fr");
  if (random32.length !== 32)
    throw new GrumpkinError(
      `nonce randomness is ${random32.length} bytes, expected 32`,
    );
  let r = 0n;
  for (const b of random32) r = (r << 8n) | BigInt(b);
  const k = await hashToGrumpkinScalar(SCHNORR_NONCE_TAG, [
    r / TWO_POW_128,
    r % TWO_POW_128,
    ask,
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

// The signer every spend and keystore mutation uses: a hedged nonce per attempt, a new draw when z lands in [p, q).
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
    `${NONCE_ATTEMPTS} hedged nonces each gave z in [p, q); sign again`,
  );
}
