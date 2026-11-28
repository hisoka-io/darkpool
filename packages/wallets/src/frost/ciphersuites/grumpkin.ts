// FROST-GRUMPKIN-POSEIDON2-v1: the RFC 9591 ciphersuite behind every note format v2 spend. The challenge (H2) is
// notev2 `challenge`, byte-identical to Noir v2/shared_v2 grumpkin::challenge, so a t-of-n group signature verifies
// in-circuit exactly like a single-signer one. Group arithmetic is @noble/curves weierstrassPoints with
// barretenberg's Grumpkin parameters. Pending outside cryptographer review with the rest of the v2 spend path.

import { Field } from "@noble/curves/abstract/modular";
import { weierstrassPoints } from "@noble/curves/abstract/weierstrass";
import { Fr } from "@aztec/foundation/fields";
import { Ciphersuite, Commitment } from "../ciphersuite.js";
import {
  AffinePoint,
  FR_MODULUS,
  GENERATOR,
  GRUMPKIN_ORDER,
  challenge,
} from "../../notev2/grumpkin.js";
import { taggedHash } from "../../notev2/sponge.js";

// Capacity-word tags, the top 8 bytes of keccak256(label). Off-circuit only.
export const FROST_TAG = {
  NONCE: 0x2b2b01e4bcf5e040n, // "hisoka.v2.frost.nonce"
  RHO: 0x0940c33a5f6c77bcn, // "hisoka.v2.frost.rho"
  MSG: 0x2dec86ed73030c2an, // "hisoka.v2.frost.msg"
  COM: 0xf642b3c034858485n, // "hisoka.v2.frost.com"
  POP: 0xc4790c6a8420084cn, // "hisoka.v2.frost.pop"
} as const;

export const FROST_TAG_LABELS: Record<keyof typeof FROST_TAG, string> = {
  NONCE: "hisoka.v2.frost.nonce",
  RHO: "hisoka.v2.frost.rho",
  MSG: "hisoka.v2.frost.msg",
  COM: "hisoka.v2.frost.com",
  POP: "hisoka.v2.frost.pop",
};

export class GrumpkinFrostError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "GrumpkinFrostError";
  }
}

const GrumpkinPoint = weierstrassPoints({
  a: 0n,
  b: FR_MODULUS - 17n,
  Fp: Field(FR_MODULUS),
  n: GRUMPKIN_ORDER,
  h: 1n,
  Gx: GENERATOR.x,
  Gy: GENERATOR.y,
}).ProjectivePoint;

type Projective = InstanceType<typeof GrumpkinPoint>;

// (0, 0) is off the curve and is how Noir's embedded_curve_ops encode the identity.
export const GRUMPKIN_IDENTITY: AffinePoint = { x: 0n, y: 0n };

const isIdentity = (p: AffinePoint): boolean => p.x === 0n && p.y === 0n;

function toProjective(p: AffinePoint, role: string): Projective {
  if (isIdentity(p)) return GrumpkinPoint.ZERO;
  const q = GrumpkinPoint.fromAffine({ x: p.x, y: p.y });
  try {
    q.assertValidity();
  } catch {
    throw new GrumpkinFrostError(
      `${role} (0x${p.x.toString(16)}, 0x${p.y.toString(16)}) is not on Grumpkin`,
    );
  }
  return q;
}

function toAffinePoint(p: Projective): AffinePoint {
  if (p.equals(GrumpkinPoint.ZERO)) return GRUMPKIN_IDENTITY;
  const a = p.toAffine();
  return { x: a.x, y: a.y };
}

const modQ = (k: bigint): bigint =>
  ((k % GRUMPKIN_ORDER) + GRUMPKIN_ORDER) % GRUMPKIN_ORDER;

// RFC 9591 section 3 SerializeScalar analogue for the message: one big-endian Fr element in exactly 32 bytes,
// so the signed bytes and the circuit's Field input are the same value.
export function encodeMessage(m: bigint): Uint8Array {
  if (m < 0n || m >= FR_MODULUS)
    throw new GrumpkinFrostError(
      "signed message must be an element of BN254 Fr",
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
      "signed message encodes a value at or above the BN254 Fr modulus",
    );
  return v;
}

const TWO_POW_128 = 1n << 128n;
const TWO_POW_254 = 1n << 254n;

// Wide reduction (two 254-bit outputs, then mod q) keeps the scalar bias below 2^-250.
async function hashToScalar(tag: bigint, inputs: bigint[]): Promise<bigint> {
  const words = inputs.map((v) => new Fr(v));
  const high = (await taggedHash(tag, [...words, new Fr(0n)])).toBigInt();
  const low = (await taggedHash(tag, [...words, new Fr(1n)])).toBigInt();
  return (high * TWO_POW_254 + low) % GRUMPKIN_ORDER;
}

function assertCommitmentPoint(p: AffinePoint, id: bigint, role: string): void {
  if (isIdentity(p))
    throw new GrumpkinFrostError(
      `signer ${id} ${role} commitment is the identity`,
    );
  toProjective(p, `signer ${id} ${role} commitment`);
}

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
    assertCommitmentPoint(c.D, c.id, "hiding");
    assertCommitmentPoint(c.E, c.id, "binding");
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

  // noble's constant-time multiply needs k in [1, q); zero is public structure (an empty sum), never a secret.
  scalarMul(k: bigint, p: AffinePoint): AffinePoint {
    const s = modQ(k);
    if (s === 0n) return GRUMPKIN_IDENTITY;
    const base = toProjective(p, "scalar-multiplication base");
    if (base.equals(GrumpkinPoint.ZERO)) return GRUMPKIN_IDENTITY;
    return toAffinePoint(base.multiply(s));
  },

  negate(p: AffinePoint): AffinePoint {
    return toAffinePoint(toProjective(p, "negated point").negate());
  },

  eq(a: AffinePoint, b: AffinePoint): boolean {
    return a.x === b.x && a.y === b.y;
  },

  // RFC 9591 H3 nonce_generate(secret): random bytes split into two 128-bit words, the mod-q secret split around p
  // so the Fr inputs lose nothing.
  async nonceScalar(random32: Uint8Array, secret: bigint): Promise<bigint> {
    if (random32.length !== 32)
      throw new GrumpkinFrostError(
        `nonce randomness is ${random32.length} bytes, expected 32`,
      );
    let r = 0n;
    for (const b of random32) r = (r << 8n) | BigInt(b);
    const s = modQ(secret);
    const k = await hashToScalar(FROST_TAG.NONCE, [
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
    toProjective(gpk, "group public key");
    const h4 = (
      await taggedHash(FROST_TAG.MSG, [new Fr(decodeMessage(msg))])
    ).toBigInt();
    const h5 = await hashCommitmentList(commitments);
    return hashToScalar(FROST_TAG.RHO, [gpk.x, gpk.y, h4, h5, id]);
  },

  // Poseidon2 output < p < q is already a canonical scalar: no truncation, unlike the BabyJubJub suite.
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
      "aggregate z fell in [p, q), which the circuit cannot read; run a fresh signing round",
    );
    this.name = "FrostRangeError";
  }
}

// The circuit takes z as a Field. A z in [p, q) (probability about 2^-137) is refused, never reduced.
export function circuitSignature(sig: { R: AffinePoint; z: bigint }): {
  r: AffinePoint;
  z: bigint;
} {
  if (isIdentity(sig.R))
    throw new GrumpkinFrostError("signature R is the identity");
  toProjective(sig.R, "signature R");
  if (sig.z <= 0n || sig.z >= GRUMPKIN_ORDER)
    throw new GrumpkinFrostError("signature z is not in [1, q)");
  if (sig.z >= FR_MODULUS) throw new FrostRangeError();
  return { r: sig.R, z: sig.z };
}
