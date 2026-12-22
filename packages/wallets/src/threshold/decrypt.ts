// Threshold decryption for the compliance key C = c * G, whose c no party holds (the GJKR ceremony in ceremony.ts).
// Member i answers a point P with D_i = c_i * P and a Chaum-Pedersen proof that log_G(V_i) = log_P(D_i)
// (Chaum, Pedersen, "Wallet Databases with Observers", CRYPTO 1992; Fiat-Shamir with a tagged Poseidon2 hash), where
// V_i = c_i * G is the member's verification key in the ceremony transcript. Any t valid answers combine by
// Lagrange interpolation in the exponent to c * P: with P = eph_pub that is the note's content key point
// (CEK = (c * eph_pub).x), and with P a nullifier point it is the compliance side of the nullifier. Jubjub has
// cofactor 8: a member answers only for a P in the prime-order subgroup (a share times a small-order point would leak
// the share mod 8), and every point of a proof is checked there too.

import {
  AffinePoint,
  GENERATOR,
  GRUMPKIN_ORDER,
  hashToGrumpkinScalar,
  isValidKey,
  pointFromX,
} from "../note/grumpkin.js";
import { grumpkinCiphersuite as cs } from "../frost/ciphersuites/grumpkin.js";

// Capacity-word tags, the top 8 bytes of keccak256(label). Off-circuit only.
export const DLEQ_TAG = 0x574955fef02fa285n; // "hisoka.compliance.dleq"
export const DLEQ_NONCE_TAG = 0xaf5288e1a1f33d90n; // "hisoka.compliance.dleq.nonce"

export class ThresholdError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ThresholdError";
  }
}

/** D = c_i * P with the proof (A, B, z): A = k * G, B = k * P, z = k + e * c_i mod q. */
export interface DleqProof {
  D: AffinePoint;
  A: AffinePoint;
  B: AffinePoint;
  z: bigint;
}

export interface Partial {
  id: bigint;
  proof: DleqProof;
}

const TWO_POW_128 = 1n << 128n;

const modQ = (k: bigint): bigint =>
  ((k % GRUMPKIN_ORDER) + GRUMPKIN_ORDER) % GRUMPKIN_ORDER;

function assertPoint(p: AffinePoint, role: string): void {
  if (!isValidKey(p))
    throw new ThresholdError(
      `${role} (0x${p.x.toString(16)}, 0x${p.y.toString(16)}) is not a key of the prime-order subgroup`,
    );
}

async function dleqChallenge(
  P: AffinePoint,
  V: AffinePoint,
  D: AffinePoint,
  A: AffinePoint,
  B: AffinePoint,
): Promise<bigint> {
  return hashToGrumpkinScalar(DLEQ_TAG, [
    GENERATOR.x,
    GENERATOR.y,
    P.x,
    P.y,
    V.x,
    V.y,
    D.x,
    D.y,
    A.x,
    A.y,
    B.x,
    B.y,
  ]);
}

function fresh32(): Uint8Array {
  const bytes = new Uint8Array(32);
  globalThis.crypto.getRandomValues(bytes);
  return bytes;
}

/**
 * Member answer for P. `share` is secret; never log it. The nonce is hedged (fresh randomness, the share and P), so a
 * failed RNG never repeats a nonce across two points and never reveals the share.
 */
export async function proveDleq(
  share: bigint,
  P: AffinePoint,
  random32: Uint8Array = fresh32(),
): Promise<DleqProof> {
  assertPoint(P, "point to decrypt");
  if (share <= 0n || share >= GRUMPKIN_ORDER)
    throw new ThresholdError("key share is not in [1, q)");
  if (random32.length !== 32)
    throw new ThresholdError(
      `nonce randomness is ${random32.length} bytes, expected 32`,
    );
  let r = 0n;
  for (const b of random32) r = (r << 8n) | BigInt(b);
  // The share enters the sponge as two 128-bit halves.
  const k = await hashToGrumpkinScalar(DLEQ_NONCE_TAG, [
    r / TWO_POW_128,
    r % TWO_POW_128,
    share / TWO_POW_128,
    share % TWO_POW_128,
    P.x,
    P.y,
  ]);
  if (k === 0n)
    throw new ThresholdError("nonce derivation reached zero; prove again");
  const V = cs.scalarMul(share, GENERATOR);
  const D = cs.scalarMul(share, P);
  const A = cs.scalarMul(k, GENERATOR);
  const B = cs.scalarMul(k, P);
  const e = await dleqChallenge(P, V, D, A, B);
  return { D, A, B, z: modQ(k + e * share) };
}

/** True when `proof` shows D = c_i * P for the c_i behind verification key V. */
export async function verifyDleq(
  V: AffinePoint,
  P: AffinePoint,
  proof: DleqProof,
): Promise<boolean> {
  const { D, A, B, z } = proof;
  if (![V, P, D, A, B].every(isValidKey)) return false;
  if (z < 0n || z >= GRUMPKIN_ORDER) return false;
  const e = await dleqChallenge(P, V, D, A, B);
  return (
    cs.eq(cs.scalarMul(z, GENERATOR), cs.add(A, cs.scalarMul(e, V))) &&
    cs.eq(cs.scalarMul(z, P), cs.add(B, cs.scalarMul(e, D)))
  );
}

export async function partialDecrypt(
  id: bigint,
  share: bigint,
  P: AffinePoint,
): Promise<Partial> {
  return { id, proof: await proveDleq(share, P) };
}

/** lambda_i(0) over the quorum's ids, mod q. */
export function lagrangeAtZero(id: bigint, quorum: readonly bigint[]): bigint {
  let num = 1n;
  let den = 1n;
  for (const j of quorum) {
    if (j === id) continue;
    num = modQ(num * j);
    den = modQ(den * (j - id));
  }
  if (den === 0n) throw new ThresholdError(`quorum repeats participant ${id}`);
  return modQ(num * inverseModQ(den));
}

function inverseModQ(a: bigint): bigint {
  let [r0, r1, s0, s1] = [modQ(a), GRUMPKIN_ORDER, 1n, 0n];
  while (r1 !== 0n) {
    const q = r0 / r1;
    [r0, r1] = [r1, r0 - q * r1];
    [s0, s1] = [s1, s0 - q * s1];
  }
  return modQ(s0);
}

export interface Combined {
  point: AffinePoint;
  used: bigint[];
  excluded: bigint[];
}

/**
 * c * P from the first `threshold` partials whose proofs verify against the transcript's verification keys. A
 * repeated member counts once, and a partial with an unknown member or a failing proof is excluded, so a forged or
 * replayed answer can never fill the quorum.
 */
export async function combine(
  P: AffinePoint,
  partials: readonly Partial[],
  verificationKeys: ReadonlyMap<bigint, AffinePoint>,
  threshold: number,
): Promise<Combined> {
  assertPoint(P, "point to decrypt");
  const used: Partial[] = [];
  const excluded: bigint[] = [];
  const seen = new Set<bigint>();
  for (const p of partials) {
    if (seen.has(p.id)) continue;
    const V = verificationKeys.get(p.id);
    if (V === undefined || !(await verifyDleq(V, P, p.proof))) {
      excluded.push(p.id);
      continue;
    }
    seen.add(p.id);
    if (used.length < threshold) used.push(p);
  }
  if (used.length < threshold)
    throw new ThresholdError(
      `${used.length} valid partials, need ${threshold} (excluded: ${excluded.join(", ") || "none"})`,
    );
  const quorum = used.map((p) => p.id);
  let point: AffinePoint = cs.identity;
  for (const p of used)
    point = cs.add(
      point,
      cs.scalarMul(lagrangeAtZero(p.id, quorum), p.proof.D),
    );
  return { point, used: quorum, excluded };
}

/** The content key of a note whose ephemeral key's x is `ephX` (either sign of y gives the same content key), from t valid partials. */
export async function thresholdCek(
  ephX: bigint,
  partials: readonly Partial[],
  verificationKeys: ReadonlyMap<bigint, AffinePoint>,
  threshold: number,
): Promise<bigint> {
  const P = await pointFromX(ephX);
  return (await combine(P, partials, verificationKeys, threshold)).point.x;
}
