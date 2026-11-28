import { describe, it, expect } from "vitest";
import { keccak256, toUtf8Bytes } from "ethers";
import {
  ATTEST_DOMAIN,
  BN254_FR,
  GRUMPKIN_GENERATOR,
  GRUMPKIN_ORDER,
  RULE_BLINDER_DOMAIN,
  RULE_DOMAIN,
  SCREEN_SCHNORR_DOMAIN,
  SCREENER_SET_DOMAIN,
  ScreeningError,
  TIER_HIGH,
  TIER_LOW,
  TIER_MEDIUM,
  attestationMessage,
  effectiveTier,
  grumpkinMul,
  isOnGrumpkin,
  ripeEpoch,
  ruleBlinder,
  ruleCommit,
  schnorrChallenge,
  screenerPublicKey,
  screenerSetHash,
  signAttestation,
  verifyAttestation,
  type AttestationFields,
} from "./attestation.js";

const hex = (v: bigint): string => "0x" + v.toString(16).padStart(64, "0");
const domainOf = (label: string): bigint =>
  BigInt(keccak256(toUtf8Bytes(label))) % BN254_FR;

// Pinned in packages/circuits-experimental/compliance/compliance_lib/src/screening.nr (kat module).
const SKS = [0x1111n, 0x2222n, 0x3333n];
const BASE: Omit<AttestationFields, "tier"> = {
  origin: 0xc0ffeen,
  depositNonce: 7n,
  assetId: 0x1234567890123456789012345678901234567890n,
  value: 100n,
  expiry: 1_800_000_000n,
  depositBinding:
    0x1961ff2315812fd2f3e459a258f5ded2dde68cd35c79c8b9fb443e1860e1fbe4n,
};

describe("screening attestation (experimental)", () => {
  it("domain tags are keccak256(label) % BN254_Fr", () => {
    expect(ATTEST_DOMAIN).toBe(domainOf("hisoka.screen.attest.v1"));
    expect(SCREEN_SCHNORR_DOMAIN).toBe(domainOf("hisoka.screen.schnorr.v1"));
    expect(SCREENER_SET_DOMAIN).toBe(domainOf("hisoka.screen.set.v1"));
    expect(RULE_DOMAIN).toBe(domainOf("hisoka.screen.rule.v1"));
    expect(RULE_BLINDER_DOMAIN).toBe(domainOf("hisoka.screen.rule.blinder.v1"));
  });

  it("KAT: generator and 5*G match the Noir embedded curve", async () => {
    expect(GRUMPKIN_GENERATOR.x).toBe(1n);
    expect(hex(GRUMPKIN_GENERATOR.y)).toBe(
      "0x0000000000000002cf135e7506a45d632d270d45f1181294833fc48d823f272c",
    );
    const five = await grumpkinMul(5n, GRUMPKIN_GENERATOR);
    expect(hex(five.x)).toBe(
      "0x1b0986d603033be6321c1804f6f8b4b14aef014e65a64d9544a6430582694387",
    );
    expect(hex(five.y)).toBe(
      "0x1abea81d71f73426f65a8c459264a01ac86750c6d8f6f4eae608fe0c8e2d982d",
    );
    expect(isOnGrumpkin(five)).toBe(true);
  });

  it("KAT: screener set hash, messages and signatures match the Noir vectors", async () => {
    const keys = await Promise.all(SKS.map((k) => screenerPublicKey(k)));
    expect(hex(await screenerSetHash(keys))).toBe(
      "0x152cc7d2a87aca205f267e0ea586a6db40d26f0ce778f3f3e510db5d391066c9",
    );
    const m1 = await attestationMessage({ ...BASE, tier: TIER_MEDIUM });
    expect(hex(m1)).toBe(
      "0x161c9e9284d885ac4fb6d59fce2360759ffb0067081fab531c23f0a29562600f",
    );
    const sig = await signAttestation(SKS[1], 0xabc1n, m1);
    expect(hex(sig.z)).toBe(
      "0x2e77cbcaa48aa7aa7fec3af79ec60a0863830d5338c106eef4d237bb17054a2e",
    );
    expect(await verifyAttestation(keys[1], sig, m1)).toBe(true);
  });

  it("rejects a signature over another tier, another key, or a mutated response", async () => {
    const y = await screenerPublicKey(SKS[0]);
    const mLow = await attestationMessage({ ...BASE, tier: TIER_LOW });
    const mHigh = await attestationMessage({ ...BASE, tier: TIER_HIGH });
    const sig = await signAttestation(SKS[0], 0x5151n, mHigh);
    expect(await verifyAttestation(y, sig, mHigh)).toBe(true);
    expect(await verifyAttestation(y, sig, mLow)).toBe(false);
    expect(
      await verifyAttestation(await screenerPublicKey(SKS[1]), sig, mHigh),
    ).toBe(false);
    expect(await verifyAttestation(y, { ...sig, z: sig.z + 1n }, mHigh)).toBe(
      false,
    );
    expect(
      await verifyAttestation(
        y,
        { ...sig, r: { x: sig.r.x, y: BN254_FR - sig.r.y } },
        mHigh,
      ),
    ).toBe(false);
  });

  it("strictest tier wins and an absent attestation counts as HIGH", () => {
    expect(effectiveTier([TIER_LOW, TIER_MEDIUM, TIER_LOW])).toBe(TIER_MEDIUM);
    expect(effectiveTier([TIER_LOW, undefined, TIER_LOW])).toBe(TIER_HIGH);
    expect(effectiveTier([TIER_LOW, TIER_LOW, TIER_LOW])).toBe(TIER_LOW);
  });

  it("KAT: ripe epoch, blinder and rule commitment match the Noir vector", async () => {
    const ripe = ripeEpoch(1_799_990_000n, TIER_MEDIUM);
    expect(ripe).toBe(0x7a135n);
    const blinder =
      await ruleBlinder(
        0x0981a88f9e119b057498a4ab99ed5379a1ea91c642454fc0c07aacc1f5cd5731n,
      );
    expect(hex(blinder)).toBe(
      "0x10093f94d8421b455a2f4a230024cb0aa07b6edfc2c551741ee7ffa0f52f9aa2",
    );
    expect(hex(await ruleCommit(ripe, BASE.origin, blinder))).toBe(
      "0x0c39a7bbe1286e29a633bdb2a834a5badd459a3a42954012a58de5d003531031",
    );
    expect(ripeEpoch(7200n, TIER_HIGH) - ripeEpoch(7200n, TIER_LOW)).toBe(72n);
  });

  it("an attestation binds the payer's origin and deposit counter", async () => {
    const y = await screenerPublicKey(SKS[0]);
    const m = await attestationMessage({ ...BASE, tier: TIER_LOW });
    const sig = await signAttestation(SKS[0], 0xabc0n, m);
    expect(await verifyAttestation(y, sig, m)).toBe(true);
    const next = await attestationMessage({
      ...BASE,
      tier: TIER_LOW,
      depositNonce: BASE.depositNonce + 1n,
    });
    expect(await verifyAttestation(y, sig, next)).toBe(false);
    const other = await attestationMessage({
      ...BASE,
      tier: TIER_LOW,
      origin: BASE.origin + 1n,
    });
    expect(await verifyAttestation(y, sig, other)).toBe(false);
  });

  it("fails closed on out-of-range inputs with actionable errors", async () => {
    await expect(signAttestation(0n, 1n, 1n)).rejects.toThrow(ScreeningError);
    await expect(
      attestationMessage({ ...BASE, tier: TIER_LOW, value: 1n << 128n }),
    ).rejects.toThrow(/u128/);
    await expect(
      attestationMessage({ ...BASE, tier: TIER_LOW, expiry: 1n << 64n }),
    ).rejects.toThrow(/u64/);
    await expect(screenerSetHash([{ x: 1n, y: 1n }])).rejects.toThrow(
      /not on Grumpkin/,
    );
    await expect(
      attestationMessage({ ...BASE, tier: TIER_LOW, depositNonce: 1n << 64n }),
    ).rejects.toThrow(/deposit nonce/);
    await expect(
      attestationMessage({ ...BASE, tier: TIER_LOW, origin: 0n }),
    ).rejects.toThrow(/origin/);
    await expect(ruleCommit(1n << 64n, 1n, 1n)).rejects.toThrow(/ripe epoch/);
  });

  it("rejects the x-twins of a signature: -R with its own challenge, and -z", async () => {
    const sk = SKS[0];
    const k = 0x7777n;
    const y = await screenerPublicKey(sk);
    const m = await attestationMessage({ ...BASE, tier: TIER_LOW });
    const r = await grumpkinMul(k, GRUMPKIN_GENERATOR);
    const twin = { x: r.x, y: BN254_FR - r.y };
    const e = await schnorrChallenge(twin, y, m);
    const z = (k + e * sk) % GRUMPKIN_ORDER;
    expect(await verifyAttestation(y, { r: twin, z }, m)).toBe(false);
    const honest = await signAttestation(sk, k, m);
    const negZ = GRUMPKIN_ORDER - honest.z;
    expect(negZ < BN254_FR).toBe(true);
    expect(await verifyAttestation(y, { r: honest.r, z: negZ }, m)).toBe(false);
    expect(await verifyAttestation(y, await signAttestation(sk, k, m), m)).toBe(
      true,
    );
  });
});
