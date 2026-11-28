// Experimental: screener attestations checked inside the deposit proof.
// Schnorr over Grumpkin (the embedded curve of BN254, y^2 = x^3 - 17 over BN254 Fr, prime order q = BN254 Fq), with
// the prime-order verification equation z*G == R + e*Y of RFC 9591 (FROST) and challenge e = Poseidon2(domain, R, Y,
// m) as in the BabyJubJub FROST suite; the ciphersuite itself has had no outside review. Scalar multiplication runs
// in barretenberg (bb.js) through @aztec/foundation, the same backend as the circuit's embedded-curve MSM.

import { Grumpkin, poseidon2Hash } from "@aztec/foundation/crypto";
import { Fq, Fr, Point } from "@aztec/foundation/fields";

// keccak256("hisoka.screen.attest.v1") % BN254_Fr
export const ATTEST_DOMAIN =
  0x0d2c8385c499fddf92cb972b36c39640b2f1858637bfda394cbf72b1a7778c8cn;
// keccak256("hisoka.screen.schnorr.v1") % BN254_Fr
export const SCREEN_SCHNORR_DOMAIN =
  0x221630e427a87938c0e52a66ebdc65955d2b9b58005b5ec31aa5a838515c4766n;
// keccak256("hisoka.screen.set.v1") % BN254_Fr
export const SCREENER_SET_DOMAIN =
  0x2eff79ed40a77d25014f836dbe7c92eaa3bbea9c8d9273d1c9446a4cb4e7e000n;
// keccak256("hisoka.screen.rule.v1") % BN254_Fr
export const RULE_DOMAIN =
  0x0055fdb5ede6522531a861d78a4b605ea51033ee9a3988f022a13efb8b75e54fn;
// keccak256("hisoka.screen.rule.blinder.v1") % BN254_Fr
export const RULE_BLINDER_DOMAIN =
  0x16b8792d3a37340b4c5ed5ca6f8d73182f78c4010c5aec7d614de641e6cacff5n;

export const TIER_LOW = 0n;
export const TIER_MEDIUM = 1n;
export const TIER_HIGH = 2n;
export type Tier = 0n | 1n | 2n;

/** Ripening windows in epochs of EPOCH_SECONDS, capped at 72 h so no private exit waits longer. */
export const EPOCH_SECONDS = 3600n;
export function windowEpochs(tier: Tier): bigint {
  switch (tier) {
    case TIER_LOW:
      return 0n;
    case TIER_MEDIUM:
      return 24n;
    case TIER_HIGH:
      return 72n;
  }
}

export const BN254_FR = Fr.MODULUS;
export const GRUMPKIN_ORDER = Fq.MODULUS;

export class ScreeningError extends Error {
  constructor(message: string) {
    super(`screening: ${message}`);
    this.name = "ScreeningError";
  }
}

export interface GrumpkinPoint {
  x: bigint;
  y: bigint;
}

export interface AttestationFields {
  /** keccak256(abi.encode(ORIGIN_DOMAIN, chainid, pool, payer)) % BN254_Fr, computed by the pool contract. */
  origin: bigint;
  /** The payer's deposit counter, read and incremented by the pool contract: one attestation, one deposit. */
  depositNonce: bigint;
  assetId: bigint;
  value: bigint;
  tier: Tier;
  /** Unix seconds; the circuit asserts now <= expiry. */
  expiry: bigint;
  /** The deposit's eph_pub.x, which ties the attestation to one note's ciphertext. */
  depositBinding: bigint;
}

export interface ScreenerSignature {
  r: GrumpkinPoint;
  z: bigint;
}

const grumpkin = new Grumpkin();

function toPoint(p: GrumpkinPoint): Point {
  return new Point(new Fr(p.x), new Fr(p.y), false);
}

function fromPoint(p: Point): GrumpkinPoint {
  if (p.isInfinite) throw new ScreeningError("unexpected point at infinity");
  return { x: p.x.toBigInt(), y: p.y.toBigInt() };
}

function assertScalar(k: bigint, label: string): void {
  if (k <= 0n || k >= GRUMPKIN_ORDER)
    throw new ScreeningError(
      `${label} must lie in [1, q) for Grumpkin order q`,
    );
}

export function isOnGrumpkin(p: GrumpkinPoint): boolean {
  if (p.x < 0n || p.x >= BN254_FR || p.y < 0n || p.y >= BN254_FR) return false;
  return (p.y * p.y - (p.x * p.x * p.x - 17n)) % BN254_FR === 0n;
}

export async function grumpkinMul(
  k: bigint,
  p: GrumpkinPoint,
): Promise<GrumpkinPoint> {
  assertScalar(k, "scalar");
  if (!isOnGrumpkin(p)) throw new ScreeningError("point is not on Grumpkin");
  return fromPoint(await grumpkin.mul(toPoint(p), new Fq(k)));
}

export async function grumpkinAdd(
  a: GrumpkinPoint,
  b: GrumpkinPoint,
): Promise<GrumpkinPoint> {
  return fromPoint(await grumpkin.add(toPoint(a), toPoint(b)));
}

export const GRUMPKIN_GENERATOR: GrumpkinPoint = fromPoint(Grumpkin.generator);

export async function screenerPublicKey(sk: bigint): Promise<GrumpkinPoint> {
  return grumpkinMul(sk, GRUMPKIN_GENERATOR);
}

export async function attestationMessage(
  f: AttestationFields,
): Promise<bigint> {
  if (f.value < 0n || f.value >= 1n << 128n)
    throw new ScreeningError("value must fit in u128");
  if (f.expiry < 0n || f.expiry >= 1n << 64n)
    throw new ScreeningError("expiry must fit in u64");
  if (f.depositNonce < 0n || f.depositNonce >= 1n << 64n)
    throw new ScreeningError("deposit nonce must fit in u64");
  if (f.origin <= 0n || f.origin >= BN254_FR)
    throw new ScreeningError("origin must lie in [1, BN254_Fr)");
  const h = await poseidon2Hash(
    [
      ATTEST_DOMAIN,
      f.origin,
      f.depositNonce,
      f.assetId,
      f.value,
      f.tier,
      f.expiry,
      f.depositBinding,
    ].map((v) => new Fr(v)),
  );
  return h.toBigInt();
}

export async function schnorrChallenge(
  r: GrumpkinPoint,
  y: GrumpkinPoint,
  m: bigint,
): Promise<bigint> {
  const h = await poseidon2Hash(
    [SCREEN_SCHNORR_DOMAIN, r.x, r.y, y.x, y.y, m].map((v) => new Fr(v)),
  );
  return h.toBigInt();
}

/**
 * `nonce` MUST be fresh and secret per signature; reusing it across two messages reveals `sk`. Taken from the caller
 * so the known-answer vectors reproduce; a production signer derives it hedged (RFC 6979 style, key and message
 * plus fresh randomness).
 */
export async function signAttestation(
  sk: bigint,
  nonce: bigint,
  m: bigint,
): Promise<ScreenerSignature> {
  assertScalar(sk, "screener key");
  assertScalar(nonce, "nonce");
  const y = await screenerPublicKey(sk);
  const r = await grumpkinMul(nonce, GRUMPKIN_GENERATOR);
  const e = await schnorrChallenge(r, y, m);
  const z = (nonce + e * sk) % GRUMPKIN_ORDER;
  // The circuit reads z as a Field, so z in [r_BN254, q) (probability about 2^-127) cannot be proven.
  if (z === 0n || z >= BN254_FR)
    throw new ScreeningError(
      "response z outside [1, BN254_Fr); re-sign with a fresh nonce",
    );
  return { r, z };
}

export async function verifyAttestation(
  y: GrumpkinPoint,
  sig: ScreenerSignature,
  m: bigint,
): Promise<boolean> {
  if (!isOnGrumpkin(y) || !isOnGrumpkin(sig.r)) return false;
  if (sig.z <= 0n || sig.z >= BN254_FR) return false;
  const e = await schnorrChallenge(sig.r, y, m);
  const lhs = await grumpkinMul(sig.z, GRUMPKIN_GENERATOR);
  const rhs = await grumpkinAdd(sig.r, await grumpkinMul(e, y));
  return lhs.x === rhs.x && lhs.y === rhs.y;
}

export async function screenerSetHash(keys: GrumpkinPoint[]): Promise<bigint> {
  for (const k of keys)
    if (!isOnGrumpkin(k))
      throw new ScreeningError("screener key is not on Grumpkin");
  const h = await poseidon2Hash(
    [SCREENER_SET_DOMAIN, ...keys.flatMap((k) => [k.x, k.y])].map(
      (v) => new Fr(v),
    ),
  );
  return h.toBigInt();
}

/** Strictest tier across every screener in the set; an absent attestation counts as HIGH, never a refusal. */
export function effectiveTier(tiers: ReadonlyArray<Tier | undefined>): Tier {
  let t: Tier = TIER_LOW;
  for (const s of tiers) {
    const v = s ?? TIER_HIGH;
    if (v > t) t = v;
  }
  return t;
}

export function ripeEpoch(nowSeconds: bigint, tier: Tier): bigint {
  if (nowSeconds < 0n) throw new ScreeningError("now must be non-negative");
  return nowSeconds / EPOCH_SECONDS + windowEpochs(tier);
}

/** Derived from the note's psi, so the wallet seed recovers it and the prover cannot pick it. */
export async function ruleBlinder(psi: bigint): Promise<bigint> {
  const h = await poseidon2Hash(
    [RULE_BLINDER_DOMAIN, psi].map((v) => new Fr(v)),
  );
  return h.toBigInt();
}

/** The ripening rule: the epoch the note ripens at and the origin a later flag would match. */
export async function ruleCommit(
  ripe: bigint,
  origin: bigint,
  blinder: bigint,
): Promise<bigint> {
  if (ripe < 0n || ripe >= 1n << 64n)
    throw new ScreeningError("ripe epoch must fit in u64");
  const h = await poseidon2Hash(
    [RULE_DOMAIN, ripe, origin, blinder].map((v) => new Fr(v)),
  );
  return h.toBigInt();
}
