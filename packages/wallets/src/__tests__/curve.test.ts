import { describe, expect, it } from "vitest";
import { jubjub } from "@noble/curves/jubjub";
import {
  type AffinePoint,
  FR_MODULUS,
  GENERATOR,
  GRUMPKIN_ORDER,
  GrumpkinError,
  add,
  assertValidKey,
  assertValidPoint,
  challenge,
  ecdhX,
  eighthPoint,
  fixedBase,
  isInSubgroup,
  isOnCurve,
  isValidKey,
  mul,
  negate,
  pointFromX,
  scalarWord,
  schnorrSign,
  schnorrVerify,
} from "../note/grumpkin";
import {
  isGrumpkinX,
  modOrder,
  mulBaseModOrder,
  samePoint,
  subPoints,
  xOnlyScalar,
} from "../keys/curve";
import { BASE_VECTORS, point } from "./helpers/baseVectors";

const R = FR_MODULUS;
const L = GRUMPKIN_ORDER;
const V = BASE_VECTORS;
const OFF = V.offSubgroup;
const IDENTITY = point(OFF.identity);
const SMALL_ORDER: [string, AffinePoint][] = [
  ["order 2", point(OFF.order2)],
  ["order 4", point(OFF.order4)],
  ["order 8", point(OFF.order8)],
];
const MIXED = point(OFF.mixed);
const OFF_CURVE = point(OFF.offCurve);
const P = point(OFF.mixedBase);

const double = (p: AffinePoint): Promise<AffinePoint> => add(p, p);

describe("Jubjub parameters", () => {
  it("equal the lab's curve file: a, d, subgroup order, cofactor and generator", () => {
    expect(jubjub.CURVE.a).toBe(BigInt(V.jubjub.a));
    expect(jubjub.CURVE.d).toBe(BigInt(V.jubjub.d));
    expect(jubjub.CURVE.n).toBe(BigInt(V.jubjub.order));
    expect(jubjub.CURVE.h).toBe(BigInt(V.jubjub.cofactor));
    expect(jubjub.CURVE.Fp.ORDER).toBe(BigInt(V.field.modulus));
    expect(GENERATOR).toEqual(point(V.jubjub.generator));
    expect(L).toBe(BigInt(V.jubjub.order));
    expect(R).toBe(BigInt(V.field.modulus));
  });

  it("stores a point as (Edwards y, Edwards x), with the subgroup order below the field", () => {
    expect(GENERATOR.x).toBe(jubjub.CURVE.Gy);
    expect(GENERATOR.y).toBe(jubjub.CURVE.Gx);
    expect(L.toString(2).length).toBe(252);
    expect(L < R).toBe(true);
    expect(negate(GENERATOR)).toEqual({ x: GENERATOR.x, y: R - GENERATOR.y });
    expect(negate(IDENTITY)).toEqual(IDENTITY);
  });
});

describe("points: on the curve, in the subgroup, valid as a key", () => {
  it("isOnCurve takes every curve point and refuses off-curve and non-canonical words", () => {
    for (const p of [GENERATOR, P, IDENTITY, MIXED])
      expect(isOnCurve(p)).toBe(true);
    for (const [, p] of SMALL_ORDER) expect(isOnCurve(p)).toBe(true);
    expect(isOnCurve(OFF_CURVE)).toBe(false);
    expect(isOnCurve({ x: 0n, y: 0n })).toBe(false);
    expect(isOnCurve({ x: P.x + R, y: P.y })).toBe(false);
    expect(isOnCurve({ x: P.x, y: P.y + R })).toBe(false);
    expect(isOnCurve({ x: -1n, y: 0n })).toBe(false);
  });

  it("isInSubgroup refuses small-order points and a key with a small-order part", () => {
    for (const p of [GENERATOR, P, IDENTITY])
      expect(isInSubgroup(p)).toBe(true);
    for (const [, p] of SMALL_ORDER) expect(isInSubgroup(p)).toBe(false);
    expect(isInSubgroup(MIXED)).toBe(false);
    expect(isInSubgroup(OFF_CURVE)).toBe(false);
  });

  it("assertValidKey wants the curve, prime order and not the identity", () => {
    expect(() => assertValidKey(GENERATOR, "G")).not.toThrow();
    expect(() => assertValidKey(P, "P")).not.toThrow();
    expect(() => assertValidKey(negate(P), "-P")).not.toThrow();
    expect(() => assertValidKey(IDENTITY, "key")).toThrow(
      /key .* is the identity/,
    );
    for (const [, p] of SMALL_ORDER)
      expect(() => assertValidKey(p, "key")).toThrow(
        /outside the prime-order subgroup/,
      );
    expect(() => assertValidKey(MIXED, "key")).toThrow(
      /outside the prime-order subgroup/,
    );
    expect(() => assertValidKey(OFF_CURVE, "key")).toThrow(/not on Jubjub/);
    expect(() => assertValidKey(MIXED, "key")).toThrow(GrumpkinError);
    expect(assertValidPoint).toBe(assertValidKey);
  });

  it("the small-order vectors have the orders their names say", async () => {
    const [t2, t4, t8] = SMALL_ORDER.map(([, p]) => p);
    expect(await double(t8)).toEqual(t4);
    expect(await double(t4)).toEqual(t2);
    await expect(double(t2)).rejects.toThrow(/reached the identity/);
    expect(await add(P, t8)).toEqual(MIXED);
  });
});

describe("scalar multiplication mod L", () => {
  it("fixedBase matches the model, for scalars below and above L", async () => {
    for (const v of V.fixedBase)
      expect(await fixedBase(BigInt(v.scalar))).toEqual(point(v.point));
    expect(await fixedBase(1n)).toEqual(GENERATOR);
    expect(await fixedBase(L + 1n)).toEqual(GENERATOR);
    expect(await fixedBase(L - 1n)).toEqual(negate(GENERATOR));
  });

  it("refuses a scalar that is zero mod L, negative, or not an element of Fr", async () => {
    for (const s of [0n, L, 2n * L, 7n * L, 8n * L]) {
      expect(s < R).toBe(true);
      await expect(fixedBase(s)).rejects.toThrow(/zero modulo the group order/);
      await expect(mul(P, s)).rejects.toThrow(/zero modulo the group order/);
    }
    for (const s of [-1n, R, R + 1n, 9n * L])
      await expect(fixedBase(s)).rejects.toThrow(/element of BLS12-381 Fr/);
    await expect(fixedBase(0n)).rejects.toBeInstanceOf(GrumpkinError);
  });

  it("mul and ecdhX match the model and agree from both sides", async () => {
    for (const v of V.ecdh) {
      const [s, p] = [BigInt(v.scalar), point(v.point)];
      expect(await ecdhX(s, p)).toBe(BigInt(v.x));
      expect(await ecdhX(s, negate(p))).toBe(BigInt(v.x));
      expect((await mul(p, s)).x).toBe(BigInt(v.x));
    }
    const [a, b] = [0x1234567n, L + 0x7654321n];
    expect(await ecdhX(a, await fixedBase(b))).toBe(
      await ecdhX(b, await fixedBase(a)),
    );
    expect(await mul(GENERATOR, a)).toEqual(await fixedBase(a));
  });

  it("refuses to multiply a point that is not a key", async () => {
    await expect(mul(IDENTITY, 5n)).rejects.toThrow(/is the identity/);
    for (const [, p] of SMALL_ORDER)
      await expect(ecdhX(5n, p)).rejects.toThrow(
        /outside the prime-order subgroup/,
      );
    await expect(ecdhX(5n, MIXED)).rejects.toThrow(
      /outside the prime-order subgroup/,
    );
    await expect(mul(OFF_CURVE, 5n)).rejects.toThrow(/not on Jubjub/);
  });

  it("add is complete on the curve and refuses an identity sum", async () => {
    expect(await add(GENERATOR, GENERATOR)).toEqual(await fixedBase(2n));
    expect(await add(P, IDENTITY)).toEqual(P);
    expect(await subPoints(await fixedBase(9n), await fixedBase(2n))).toEqual(
      await fixedBase(7n),
    );
    await expect(add(P, negate(P))).rejects.toThrow(/reached the identity/);
    await expect(subPoints(P, P)).rejects.toBeInstanceOf(GrumpkinError);
    await expect(add(P, OFF_CURVE)).rejects.toThrow(/not on Jubjub/);
  });

  it("subPoints refuses either point when it is not a key", async () => {
    for (const bad of [
      IDENTITY,
      MIXED,
      OFF_CURVE,
      ...SMALL_ORDER.map(([, p]) => p),
    ]) {
      await expect(subPoints(bad, P)).rejects.toThrow(/minuend/);
      await expect(subPoints(P, bad)).rejects.toThrow(/subtrahend/);
    }
  });

  it("multiplies one point many times, past every switch to a table, as an independent double-and-add does", async () => {
    const ladder = (p: AffinePoint, s: bigint): AffinePoint => {
      let acc = jubjub.ExtendedPoint.ZERO;
      const base = jubjub.ExtendedPoint.fromAffine({ x: p.y, y: p.x });
      for (const bit of (s % L).toString(2)) {
        acc = acc.double();
        if (bit === "1") acc = acc.add(base);
      }
      const { x, y } = acc.toAffine();
      return { x: y, y: x };
    };
    const scalars = [1n, 2n, L - 1n, L + 5n, R - 1n, 1n << 251n, 0x1234567n];
    const others = await Promise.all(
      Array.from({ length: 70 }, (_, i) => fixedBase(BigInt(i) + 1000n)),
    );
    for (let round = 0; round < 2; round++) {
      for (const s of scalars) expect(await mul(P, s)).toEqual(ladder(P, s));
      for (const q of others) expect(await mul(q, 3n)).toEqual(ladder(q, 3n));
    }
  });

  it("refuses a bad point every time, also between uses of the key it was made from", async () => {
    for (let i = 0; i < 5; i++) {
      await mul(P, BigInt(i) + 2n);
      for (const bad of [MIXED, OFF_CURVE, IDENTITY, { x: P.x + R, y: P.y }]) {
        await expect(mul(bad, 5n)).rejects.toBeInstanceOf(GrumpkinError);
        expect(isValidKey(bad)).toBe(false);
      }
    }
  });
});

describe("eighth point: the subgroup witness", () => {
  it("matches the model and gives the point back after three doublings", async () => {
    for (const v of V.eighth) {
      const q = eighthPoint(point(v.point));
      expect(q).toEqual(point(v.eighth));
      expect(await double(await double(await double(q)))).toEqual(
        point(v.point),
      );
      expect(isInSubgroup(q)).toBe(true);
    }
  });

  it("has no witness for a point outside the subgroup or for the identity", () => {
    expect(() => eighthPoint(MIXED)).toThrow(
      /outside the prime-order subgroup/,
    );
    for (const [, p] of SMALL_ORDER)
      expect(() => eighthPoint(p)).toThrow(/outside the prime-order subgroup/);
    expect(() => eighthPoint(IDENTITY)).toThrow(/is the identity/);
    expect(() => eighthPoint(OFF_CURVE)).toThrow(/not on Jubjub/);
  });
});

describe("lifting a point from its x", () => {
  it("returns the key with that x, one of its two signs", async () => {
    for (const p of [GENERATOR, P, ...V.fixedBase.map((v) => point(v.point))]) {
      const lifted = await pointFromX(p.x);
      expect(lifted.x).toBe(p.x);
      expect([p.y, R - p.y]).toContain(lifted.y);
      expect(await isGrumpkinX(p.x)).toBe(true);
    }
  });

  it("refuses an x off the curve, outside Fr, or of a point that is not a key", async () => {
    const noPoint = BigInt(OFF.noPointX);
    await expect(pointFromX(noPoint)).rejects.toThrow(
      /not the x of a Jubjub point/,
    );
    await expect(pointFromX(R)).rejects.toThrow(/not below r/);
    await expect(pointFromX(P.x + R)).rejects.toThrow(/not below r/);
    await expect(pointFromX(-1n)).rejects.toThrow(/not below r/);
    await expect(pointFromX(IDENTITY.x)).rejects.toThrow(/is the identity/);
    for (const p of [MIXED, ...SMALL_ORDER.map(([, q]) => q)])
      await expect(pointFromX(p.x)).rejects.toThrow(
        /outside the prime-order subgroup/,
      );
    for (const x of [noPoint, R, IDENTITY.x, MIXED.x, point(OFF.order2).x])
      expect(await isGrumpkinX(x)).toBe(false);
  });
});

describe("scalar word: u with 2^251 + 1 + u = s mod L", () => {
  const OFFSET = (1n << 251n) + 1n;

  it("matches the model: the smallest word and its 252 bits from the lowest up", () => {
    for (const v of V.scalarWord) {
      const { u, bits } = scalarWord(BigInt(v.scalar));
      expect(u).toBe(BigInt(v.u));
      expect(bits.join("")).toBe(v.bits);
      expect(bits).toHaveLength(252);
      expect((OFFSET + u) % L).toBe(BigInt(v.scalar) % L);
      expect(u < L).toBe(true);
      expect(
        bits.reduce((acc, b, i) => acc + (BigInt(b) << BigInt(i)), 0n),
      ).toBe(u);
      expect(v.second === null).toBe(u + L >= 1n << 252n);
    }
  });

  it("gives zero mod L a word, and the offset itself the zero word", () => {
    expect(scalarWord(0n).u).toBe(L - OFFSET);
    expect(scalarWord(L)).toEqual(scalarWord(0n));
    expect(scalarWord(7n * L)).toEqual(scalarWord(0n));
    expect(scalarWord(OFFSET).u).toBe(0n);
    expect(scalarWord(OFFSET - 1n).u).toBe(L - 1n);
    expect(scalarWord(-1n)).toEqual(scalarWord(L - 1n));
  });
});

describe("Schnorr under the 252-bit challenge word", () => {
  it("derives e = 2^251 + 1 + (c mod 2^252) mod L as the model does", async () => {
    for (const v of V.challenge) {
      const e = await challenge(point(v.r), point(v.ak), BigInt(v.m));
      expect(e).toBe(BigInt(v.e));
      expect(e).toBe(((1n << 251n) + 1n + (BigInt(v.c) % (1n << 252n))) % L);
      expect(e).not.toBe(BigInt(v.c) % L);
    }
  });

  it("signs exactly what the model signs, and verifies it", async () => {
    for (const v of V.signature) {
      const [ask, k, m] = [BigInt(v.ask), BigInt(v.k), BigInt(v.m)];
      const sig = await schnorrSign(ask, k, m);
      expect(sig).toEqual({ r: point(v.r), z: BigInt(v.z) });
      expect(await fixedBase(ask)).toEqual(point(v.ak));
      expect(await schnorrVerify(point(v.ak), sig, m)).toBe(true);
    }
  });

  it("rejects every tampering, a non-canonical z and a zero z", async () => {
    const v = V.signature[0];
    const [ak, m] = [point(v.ak), BigInt(v.m)];
    const sig = { r: point(v.r), z: BigInt(v.z) };
    expect(await schnorrVerify(ak, sig, m)).toBe(true);
    expect(await schnorrVerify(ak, sig, m + 1n)).toBe(false);
    expect(await schnorrVerify(ak, { ...sig, z: sig.z + 1n }, m)).toBe(false);
    expect(await schnorrVerify(ak, { ...sig, z: sig.z + L }, m)).toBe(false);
    expect(await schnorrVerify(ak, { ...sig, z: 0n }, m)).toBe(false);
    expect(await schnorrVerify(ak, { ...sig, z: L }, m)).toBe(false);
    expect(await schnorrVerify(ak, { ...sig, r: negate(sig.r) }, m)).toBe(
      false,
    );
    expect(await schnorrVerify(negate(ak), sig, m)).toBe(false);
    expect(await schnorrVerify(ak, { ...sig, r: OFF_CURVE }, m)).toBe(false);
    expect(await schnorrVerify(ak, { ...sig, r: IDENTITY }, m)).toBe(false);
    const aliasR = { x: sig.r.x + R, y: sig.r.y };
    expect(await schnorrVerify(ak, { ...sig, r: aliasR }, m)).toBe(false);
    expect(await schnorrVerify({ x: ak.x + R, y: ak.y }, sig, m)).toBe(false);
  });

  it("rejects the zero-nonce signature, whose R is the identity and whose equation holds", async () => {
    const v = V.signature[0];
    const [ak, m, sk] = [point(v.ak), BigInt(v.m), BigInt(v.ask)];
    const z = ((await challenge(IDENTITY, ak, m)) * sk) % L;
    expect(await mul(ak, await challenge(IDENTITY, ak, m))).toEqual(
      await fixedBase(z),
    );
    expect(await schnorrVerify(ak, { r: IDENTITY, z }, m)).toBe(false);
  });

  it("rejects a signer key that is the identity, of small order, or outside the subgroup", async () => {
    const v = V.signature[0];
    const m = BigInt(v.m);
    const sig = { r: point(v.r), z: BigInt(v.z) };
    const t8 = point(OFF.order8);
    for (const bad of [
      IDENTITY,
      ...SMALL_ORDER.map(([, p]) => p),
      await add(point(v.ak), t8),
      OFF_CURVE,
    ])
      expect(await schnorrVerify(bad, sig, m)).toBe(false);
    const zeroNonce = { r: IDENTITY, z: 0n };
    expect(await schnorrVerify(IDENTITY, zeroNonce, m)).toBe(false);
  });

  it("rejects a key with an order-8 part even when the nonce is ground until the equation holds", async () => {
    const sk = 0x1234567n;
    const m = 0x77n;
    const mixedKey = await add(await fixedBase(sk), point(OFF.order8));
    const ext = (p: AffinePoint) =>
      jubjub.ExtendedPoint.fromAffine({ x: p.y, y: p.x });
    let k = 0n;
    let r = GENERATOR;
    let e = 1n;
    while (e % 8n !== 0n) {
      k += 1n;
      r = await fixedBase(k);
      e = await challenge(r, mixedKey, m);
    }
    const z = (k + e * sk) % L;
    const equation = jubjub.ExtendedPoint.BASE.multiply(z).subtract(
      ext(mixedKey).multiply(e),
    );
    expect(equation.equals(ext(r))).toBe(true);
    expect(await schnorrVerify(mixedKey, { r, z }, m)).toBe(false);
  });

  it("refuses a key or nonce that is zero mod L and a message outside Fr", async () => {
    await expect(schnorrSign(L, 5n, 1n)).rejects.toThrow(
      /authority secret is zero modulo the group order/,
    );
    await expect(schnorrSign(5n, 3n * L, 1n)).rejects.toThrow(
      /signing nonce is zero modulo the group order/,
    );
    await expect(schnorrSign(5n, 7n, R)).rejects.toThrow(/signed message/);
    expect((await schnorrSign(L + 5n, L + 7n, 1n)).z).toBe(
      (await schnorrSign(5n, 7n, 1n)).z,
    );
  });
});

describe("key-tree scalars mod L", () => {
  it("modOrder, mulBaseModOrder and xOnlyScalar reduce mod L and refuse zero", async () => {
    expect(modOrder(-1n)).toBe(L - 1n);
    expect(modOrder(R)).toBe(R % L);
    for (const v of V.fixedBase) {
      const s = BigInt(v.scalar);
      expect(await mulBaseModOrder(s, "s")).toEqual(point(v.point));
      expect(xOnlyScalar(s, "s")).toBe(s % L);
      expect(await fixedBase(xOnlyScalar(s, "s"))).toEqual(point(v.point));
    }
    expect(await mulBaseModOrder(R + 5n, "s")).toEqual(
      await fixedBase((R + 5n) % L),
    );
    expect(await mulBaseModOrder(-1n, "s")).toEqual(negate(GENERATOR));
    await expect(mulBaseModOrder(L, "k")).rejects.toThrow(
      /k is zero modulo the group order/,
    );
    await expect(mulBaseModOrder(0n, "k")).rejects.toBeInstanceOf(
      GrumpkinError,
    );
    expect(xOnlyScalar(12345n, "s")).toBe(12345n);
    expect(xOnlyScalar(L + 7n, "s")).toBe(7n);
    expect(() => xOnlyScalar(L, "s")).toThrow(/zero modulo/);
    expect(() => xOnlyScalar(7n * L, "s")).toThrow(/zero modulo/);
  });

  it("samePoint compares both coordinates", () => {
    expect(samePoint(P, { ...P })).toBe(true);
    expect(samePoint(P, negate(P))).toBe(false);
  });
});
