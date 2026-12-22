// FROST-GRUMPKIN-POSEIDON2-v1: the RFC 9591 ciphersuite behind every note spend, over Jubjub's prime-order subgroup.
// The challenge (H2) is note `challenge`, the scalar the circuits' signature check multiplies by, so a t-of-n group
// signature verifies in-circuit exactly like a single-signer one. Jubjub has cofactor 8: every received key, share and
// commitment passes `isValidElement` (prime-order subgroup, not the identity) before it is hashed or multiplied.
// Pending outside cryptographer review with the rest of the spend path.

import type { ExtPointType } from "@noble/curves/abstract/edwards";
import { jubjub } from "@noble/curves/jubjub";
import { Fr } from "../../crypto/fields.js";
import { Ciphersuite, Commitment } from "../ciphersuite.js";
import {
  AffinePoint,
  FR_MODULUS,
  GENERATOR,
  GRUMPKIN_ORDER,
  challenge,
  hashToGrumpkinScalar,
  isOnCurve,
  isValidKey,
} from "../../note/grumpkin.js";
import { taggedHash } from "../../note/sponge.js";

// Capacity-word tags, the top 8 bytes of keccak256(label). Off-circuit only.
export const FROST_TAG = {
  NONCE: 0x497366633a57b30dn, // "hisoka.howl.frost.nonce"
  RHO: 0x85195ce9d1aef10cn, // "hisoka.howl.frost.rho"
  MSG: 0x82f5ae6727f0f892n, // "hisoka.howl.frost.msg"
  COM: 0x10d705afaba0c2cen, // "hisoka.howl.frost.com"
  POP: 0xa82d188437456c62n, // "hisoka.howl.frost.pop"
  TRANSCRIPT: 0x60baa5f661fea79fn, // "hisoka.howl.gjkr.transcript"
} as const;

export const FROST_TAG_LABELS: Record<keyof typeof FROST_TAG, string> = {
  NONCE: "hisoka.howl.frost.nonce",
  RHO: "hisoka.howl.frost.rho",
  MSG: "hisoka.howl.frost.msg",
  COM: "hisoka.howl.frost.com",
  POP: "hisoka.howl.frost.pop",
  TRANSCRIPT: "hisoka.howl.gjkr.transcript",
};

export class GrumpkinFrostError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "GrumpkinFrostError";
  }
}

const Point = jubjub.ExtendedPoint;

// A point is (x, y) = (Edwards y, Edwards x), so the identity is (1, 0).
export const GRUMPKIN_IDENTITY: AffinePoint = { x: 1n, y: 0n };

const isIdentity = (p: AffinePoint): boolean => p.x === 1n && p.y === 0n;

const hex = (p: AffinePoint): string =>
  `(0x${p.x.toString(16)}, 0x${p.y.toString(16)})`;

function toProjective(p: AffinePoint, role: string): ExtPointType {
  if (!isOnCurve(p))
    throw new GrumpkinFrostError(`${role} ${hex(p)} is not on Jubjub`);
  return Point.fromAffine({ x: p.y, y: p.x });
}

function toAffinePoint(p: ExtPointType): AffinePoint {
  const { x, y } = p.toAffine();
  return { x: y, y: x };
}

function assertGroupKey(p: AffinePoint, role: string): void {
  if (isIdentity(p)) throw new GrumpkinFrostError(`${role} is the identity`);
  toProjective(p, role);
  if (!isValidKey(p))
    throw new GrumpkinFrostError(
      `${role} ${hex(p)} is outside the prime-order subgroup`,
    );
}

const modQ = (k: bigint): bigint =>
  ((k % GRUMPKIN_ORDER) + GRUMPKIN_ORDER) % GRUMPKIN_ORDER;

// RFC 9591 section 3 SerializeScalar analogue for the message: one big-endian Fr element in exactly 32 bytes,
// so the signed bytes and the circuit's field input are the same value.
export function encodeMessage(m: bigint): Uint8Array {
  if (m < 0n || m >= FR_MODULUS)
    throw new GrumpkinFrostError(
      "signed message must be an element of BLS12-381 Fr",
    );
  const out = new Uint8Array(32);
  let v = m;
  for (let i = 31; i >= 0; i--) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

export function decodeMessage(msg: Uint8Array): bigint {
  if (msg.length !== 32)
    throw new GrumpkinFrostError(
      `signed message is ${msg.length} bytes, expected exactly 32`,
    );
  let v = 0n;
  for (const b of msg) v = (v << 8n) | BigInt(b);
  if (v >= FR_MODULUS)
    throw new GrumpkinFrostError(
      "signed message encodes a value at or above the BLS12-381 Fr modulus",
    );
  return v;
}

const TWO_POW_128 = 1n << 128n;

async function hashCommitmentList(
  commitments: Commitment<AffinePoint>[],
): Promise<bigint> {
  const sorted = [...commitments].sort((a, b) =>
    a.id < b.id ? -1 : a.id > b.id ? 1 : 0,
  );
  const words: Fr[] = [];
  for (let i = 0; i < sorted.length; i++) {
    const c = sorted[i];
    if (c.id <= 0n || c.id >= GRUMPKIN_ORDER)
      throw new GrumpkinFrostError(
        `signer identifier ${c.id} is not in [1, q)`,
      );
    if (i > 0 && sorted[i - 1].id === c.id)
      throw new GrumpkinFrostError(
        `signer ${c.id} appears twice in the commitment list`,
      );
    assertGroupKey(c.D, `signer ${c.id} hiding commitment`);
    assertGroupKey(c.E, `signer ${c.id} binding commitment`);
    words.push(
      new Fr(c.id),
      new Fr(c.D.x),
      new Fr(c.D.y),
      new Fr(c.E.x),
      new Fr(c.E.y),
    );
  }
  return (await taggedHash(FROST_TAG.COM, words)).toBigInt();
}

export const grumpkinCiphersuite: Ciphersuite<AffinePoint> = {
  name: "FROST-GRUMPKIN-POSEIDON2-v1",
  generator: GENERATOR,
  identity: GRUMPKIN_IDENTITY,
  order: GRUMPKIN_ORDER,

  add(a: AffinePoint, b: AffinePoint): AffinePoint {
    return toAffinePoint(
      toProjective(a, "addend").add(toProjective(b, "addend")),
    );
  },

  // noble's constant-time multiply needs k in [1, L); zero is public structure (an empty sum), never a secret.
  scalarMul(k: bigint, p: AffinePoint): AffinePoint {
    const s = modQ(k);
    const base = toProjective(p, "scalar-multiplication base");
    if (s === 0n || base.equals(Point.ZERO)) return GRUMPKIN_IDENTITY;
    return toAffinePoint(base.multiply(s));
  },

  negate(p: AffinePoint): AffinePoint {
    return toAffinePoint(toProjective(p, "negated point").negate());
  },

  eq(a: AffinePoint, b: AffinePoint): boolean {
    return a.x === b.x && a.y === b.y;
  },

  isValidElement: isValidKey,

  // RFC 9591 H3 nonce_generate(secret): random bytes split into two 128-bit words, then the secret's residue mod L
  // as a high and a low word (the high word is zero, L being below r).
  async nonceScalar(random32: Uint8Array, secret: bigint): Promise<bigint> {
    if (random32.length !== 32)
      throw new GrumpkinFrostError(
        `nonce randomness is ${random32.length} bytes, expected 32`,
      );
    let r = 0n;
    for (const b of random32) r = (r << 8n) | BigInt(b);
    const s = modQ(secret);
    const k = await hashToGrumpkinScalar(FROST_TAG.NONCE, [
      r / TWO_POW_128,
      r % TWO_POW_128,
      s / FR_MODULUS,
      s % FR_MODULUS,
    ]);
    if (k === 0n)
      throw new GrumpkinFrostError(
        "nonce derivation reached zero; draw fresh randomness",
      );
    return k;
  },

  // RFC 9591 4.4: rho_i = H1(gpk || H4(msg) || H5(commitment list) || i).
  async bindingFactor(
    gpk: AffinePoint,
    msg: Uint8Array,
    commitments: Commitment<AffinePoint>[],
    id: bigint,
  ): Promise<bigint> {
    assertGroupKey(gpk, "group public key");
    const h4 = (
      await taggedHash(FROST_TAG.MSG, [new Fr(decodeMessage(msg))])
    ).toBigInt();
    const h5 = await hashCommitmentList(commitments);
    return hashToGrumpkinScalar(FROST_TAG.RHO, [gpk.x, gpk.y, h4, h5, id]);
  },

  // One challenge scalar per (R, key, message): the low 252 bits of the hash, offset, mod L, as the circuits read it.
  async challenge(
    R: AffinePoint,
    gpk: AffinePoint,
    msg: Uint8Array,
  ): Promise<bigint> {
    return challenge(R, gpk, decodeMessage(msg));
  },
};

export class FrostRangeError extends Error {
  constructor() {
    super(
      "aggregate z is at or above the group order, which the circuit cannot read; run a fresh signing round",
    );
    this.name = "FrostRangeError";
  }
}

// The circuit takes z as the 252-bit word of a scalar below L. A z of L or more is refused, never reduced.
export function circuitSignature(sig: { R: AffinePoint; z: bigint }): {
  r: AffinePoint;
  z: bigint;
} {
  assertGroupKey(sig.R, "signature R");
  if (sig.z <= 0n) throw new GrumpkinFrostError("signature z is not in [1, q)");
  if (sig.z >= GRUMPKIN_ORDER) throw new FrostRangeError();
  return { r: sig.R, z: sig.z };
}
