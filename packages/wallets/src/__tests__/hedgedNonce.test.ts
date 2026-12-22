import { describe, it, expect } from "vitest";
import { keccak256, toUtf8Bytes } from "ethers";
import {
  FR_MODULUS,
  GRUMPKIN_ORDER,
  GrumpkinError,
  SCHNORR_NONCE_TAG,
  SignatureRangeError,
  challenge,
  fixedBase,
  hashToGrumpkinScalar,
  hedgedNonce,
  schnorrSign,
  schnorrSignHedged,
  schnorrVerify,
} from "../note/grumpkin.js";
import { BASE_VECTORS, bytes } from "./helpers/baseVectors";

const ASK = 0x2a5e1f0c9b8d7e6f5a4b3c2d1e0f9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2fn;
const COUNTING = Uint8Array.from({ length: 32 }, (_, i) => i);
const FAILED_RNG = new Uint8Array(32);

const mod = (a: bigint, m: bigint): bigint => ((a % m) + m) % m;

function inverse(a: bigint, m: bigint): bigint {
  let [r0, r1, s0, s1] = [mod(a, m), m, 1n, 0n];
  while (r1 !== 0n) {
    const q = r0 / r1;
    [r0, r1] = [r1, r0 - q * r1];
    [s0, s1] = [s1, s0 - q * s1];
  }
  return mod(s0, m);
}

/** The key two signatures give away when they share a nonce: z1 - z2 = (e1 - e2) * ask mod L. */
async function keyFromTwoSignatures(
  m1: bigint,
  m2: bigint,
  sigs: [
    { r: { x: bigint; y: bigint }; z: bigint },
    { r: { x: bigint; y: bigint }; z: bigint },
  ],
): Promise<bigint> {
  const ak = await fixedBase(ASK);
  const e1 = await challenge(sigs[0].r, ak, m1);
  const e2 = await challenge(sigs[1].r, ak, m2);
  return mod(
    (sigs[0].z - sigs[1].z) * inverse(e1 - e2, GRUMPKIN_ORDER),
    GRUMPKIN_ORDER,
  );
}

describe("hedged Schnorr nonces", () => {
  it("derives its tag from the label like every other capacity tag", () => {
    const label = keccak256(toUtf8Bytes("hisoka.howl.schnorr.nonce"));
    expect(SCHNORR_NONCE_TAG).toBe(BigInt(`0x${label.slice(2, 18)}`));
  });

  it("pins the derivation against the model, the key taken mod L", async () => {
    for (const v of BASE_VECTORS.nonce) {
      const k = await hedgedNonce(BigInt(v.ask), BigInt(v.m), bytes(v.random));
      expect(k).toBe(BigInt(v.k));
      expect(k).toBeGreaterThan(0n);
      expect(k).toBeLessThan(GRUMPKIN_ORDER);
    }
    expect(ASK).toBeGreaterThan(GRUMPKIN_ORDER);
    expect(await hedgedNonce(ASK % GRUMPKIN_ORDER, 0x77n, COUNTING)).toBe(
      await hedgedNonce(ASK, 0x77n, COUNTING),
    );
  });

  it("reduces two hash words, a uniform integer below r^2, to a scalar mod L", async () => {
    for (const v of BASE_VECTORS.hashToScalar) {
      expect(
        await hashToGrumpkinScalar(BigInt(v.tag), v.inputs.map(BigInt)),
      ).toBe(BigInt(v.scalar));
    }
  });

  it("is a function of the randomness, the key and the message", async () => {
    const k = await hedgedNonce(ASK, 0x77n, COUNTING);
    expect(await hedgedNonce(ASK, 0x77n, COUNTING)).toBe(k);
    expect(await hedgedNonce(ASK, 0x78n, COUNTING)).not.toBe(k);
    expect(await hedgedNonce(ASK + 1n, 0x77n, COUNTING)).not.toBe(k);
    expect(await hedgedNonce(ASK, 0x77n, FAILED_RNG)).not.toBe(k);
  });

  it("keeps the key secret when the RNG repeats, where a repeated plain nonce gives it away", async () => {
    const [m1, m2] = [0x1001n, 0x2002n];
    const k = 0x5eedn;
    const plain: [
      Awaited<ReturnType<typeof schnorrSign>>,
      Awaited<ReturnType<typeof schnorrSign>>,
    ] = [await schnorrSign(ASK, k, m1), await schnorrSign(ASK, k, m2)];
    expect(await keyFromTwoSignatures(m1, m2, plain)).toBe(
      ASK % GRUMPKIN_ORDER,
    );

    const failed = () => new Uint8Array(FAILED_RNG);
    const hedged: [
      Awaited<ReturnType<typeof schnorrSign>>,
      Awaited<ReturnType<typeof schnorrSign>>,
    ] = [
      await schnorrSignHedged(ASK, m1, failed),
      await schnorrSignHedged(ASK, m2, failed),
    ];
    expect(hedged[0].r).not.toEqual(hedged[1].r);
    expect(await keyFromTwoSignatures(m1, m2, hedged)).not.toBe(
      ASK % GRUMPKIN_ORDER,
    );
  });

  it("signs what schnorrVerify accepts, one draw per signature", async () => {
    const ak = await fixedBase(ASK);
    const sig = await schnorrSignHedged(ASK, 0x99n);
    expect(await schnorrVerify(ak, sig, 0x99n)).toBe(true);
    expect(await schnorrVerify(ak, sig, 0x9an)).toBe(false);

    let draws = 0;
    const counted = () => {
      draws += 1;
      return Uint8Array.from({ length: 32 }, () => draws);
    };
    const again = await schnorrSignHedged(ASK, 0x99n, counted);
    expect(await schnorrVerify(ak, again, 0x99n)).toBe(true);
    expect(draws).toBe(1);
    expect(new SignatureRangeError()).toBeInstanceOf(Error);
  });

  it("refuses a bad key, message or randomness length", async () => {
    await expect(hedgedNonce(0n, 1n, COUNTING)).rejects.toBeInstanceOf(
      GrumpkinError,
    );
    await expect(hedgedNonce(GRUMPKIN_ORDER, 1n, COUNTING)).rejects.toThrow(
      /zero modulo the group order/,
    );
    await expect(hedgedNonce(ASK, FR_MODULUS, COUNTING)).rejects.toBeInstanceOf(
      GrumpkinError,
    );
    await expect(
      hedgedNonce(ASK, 1n, new Uint8Array(31)),
    ).rejects.toBeInstanceOf(GrumpkinError);
  });
});
