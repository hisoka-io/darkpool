import { describe, it, expect } from "vitest";
import { keccak256, toUtf8Bytes } from "ethers";
import {
  Commitment,
  FROST_TAG,
  FROST_TAG_LABELS,
  FrostRangeError,
  GRUMPKIN_IDENTITY,
  GrumpkinFrostError,
  NonceHandle,
  circuitSignature,
  commit,
  coordinatorAggregate,
  decodeGrumpkinMessage,
  encodeGrumpkinMessage,
  groupCommitment,
  bindingFactors,
  grumpkinCiphersuite as cs,
  signShare,
  verify,
} from "../frost/index.js";
import {
  AffinePoint,
  FR_MODULUS,
  GENERATOR,
  GRUMPKIN_ORDER,
  fixedBase,
  mul,
  schnorrVerify,
} from "../notev2/index.js";

const modQ = (k: bigint): bigint =>
  ((k % GRUMPKIN_ORDER) + GRUMPKIN_ORDER) % GRUMPKIN_ORDER;

// Trusted-dealer Shamir split (RFC 9591 Appendix C), test-only: f(x) = s + a1 x mod q.
function dealerShares(
  secret: bigint,
  a1: bigint,
  ids: bigint[],
): Map<bigint, bigint> {
  return new Map(ids.map((i) => [i, modQ(secret + a1 * i)]));
}

function fixedBytes(seed: number): Uint8Array {
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) out[i] = (seed * 31 + i * 7 + 1) & 0xff;
  return out;
}

function rand32(): Uint8Array {
  const b = new Uint8Array(32);
  globalThis.crypto.getRandomValues(b);
  return b;
}

async function frostSign(
  signers: bigint[],
  shares: Map<bigint, bigint>,
  gpk: AffinePoint,
  m: bigint,
  randomness: (id: bigint, which: 0 | 1) => Uint8Array,
): Promise<{ R: AffinePoint; z: bigint }> {
  const msg = encodeGrumpkinMessage(m);
  const rounds = new Map<
    bigint,
    { nonces: NonceHandle; commitment: Commitment<AffinePoint> }
  >();
  for (const id of signers) {
    const share = shares.get(id);
    if (share === undefined) throw new Error(`no share for signer ${id}`);
    rounds.set(
      id,
      await commit(cs, id, share, randomness(id, 0), randomness(id, 1)),
    );
  }
  const commitments = [...rounds.values()].map((r) => r.commitment);
  const R = groupCommitment(
    cs,
    commitments,
    await bindingFactors(cs, gpk, msg, commitments),
  );
  const partials = [];
  for (const id of signers) {
    const round = rounds.get(id);
    const share = shares.get(id);
    if (round === undefined || share === undefined)
      throw new Error(`signer ${id} lost its round`);
    partials.push({
      id,
      z: await signShare(cs, id, round.nonces, share, gpk, msg, commitments),
      publicShare: cs.scalarMul(share, GENERATOR),
    });
  }
  return coordinatorAggregate(
    cs,
    R,
    gpk,
    msg,
    commitments,
    partials,
    signers.length,
  );
}

// Group secret in [p, q): a FROST group key need not be a canonical Fr element, only its signature z must be.
const GROUP_SECRET = FR_MODULUS + 0x3039n;
const A1 = 0x1d2c3b4a5968778695a4b3c2d1e0f0e1d2c3b4a5968778695a4b3c2d1e0fn;
const IDS = [1n, 2n, 3n];
const KAT_MESSAGE = 0x0defn;

// Pinned in Noir v2/shared_v2/src/fixtures.nr verifies_a_ts_frost_2_of_3_group_signature.
const KAT_GPK: AffinePoint = {
  x: 0x11c4052a58dbe4163539f0913237fdd157512259717fe84c58d3487f80e3f0e5n,
  y: 0x1bac1d8e57201e1bfd25565d10b123a15303eb1fe932fbc698e65b415eb822b1n,
};
const KAT_R: AffinePoint = {
  x: 0x2d988bfca466113c599fb1939ce7631b79b19de8746eb2f19c782cab30af05f3n,
  y: 0x2c8ad8aa47ede9335ea6a939f52105956d2ffec2984d9044c4216c254bb63306n,
};
const KAT_Z =
  0x1a0dc899f9dc379f693e6bfac1e6e639a02fbfbbfc7fbb4f665867318037331cn;

describe("FROST-GRUMPKIN-POSEIDON2-v1", () => {
  it("derives every FROST tag from its keccak label", () => {
    for (const name of Object.keys(FROST_TAG) as (keyof typeof FROST_TAG)[]) {
      expect(FROST_TAG[name]).toBe(
        BigInt(keccak256(toUtf8Bytes(FROST_TAG_LABELS[name])).slice(0, 18)),
      );
    }
  });

  it("encodes the message as exactly one 32-byte Fr element", () => {
    expect(decodeGrumpkinMessage(encodeGrumpkinMessage(FR_MODULUS - 1n))).toBe(
      FR_MODULUS - 1n,
    );
    expect(() => encodeGrumpkinMessage(FR_MODULUS)).toThrow(GrumpkinFrostError);
    expect(() => decodeGrumpkinMessage(new Uint8Array(31))).toThrow(
      GrumpkinFrostError,
    );
    expect(() => decodeGrumpkinMessage(new Uint8Array(33))).toThrow(
      GrumpkinFrostError,
    );
    expect(() => decodeGrumpkinMessage(new Uint8Array(32).fill(0xff))).toThrow(
      GrumpkinFrostError,
    );
  });

  it("2-of-3: every signer pair yields one signature the circuit's verifier accepts", async () => {
    const shares = dealerShares(GROUP_SECRET, A1, IDS);
    const gpk = cs.scalarMul(GROUP_SECRET, GENERATOR);
    for (const pair of [
      [1n, 2n],
      [1n, 3n],
      [2n, 3n],
    ]) {
      const sig = await frostSign(pair, shares, gpk, KAT_MESSAGE, () =>
        rand32(),
      );
      expect(
        await verify(cs, gpk, encodeGrumpkinMessage(KAT_MESSAGE), sig),
      ).toBe(true);
      const { r, z } = circuitSignature(sig);
      expect(await schnorrVerify(gpk, { r, z }, KAT_MESSAGE)).toBe(true);
      expect(await schnorrVerify(gpk, { r, z }, KAT_MESSAGE + 1n)).toBe(false);
    }
  });

  it("1-of-1 group: the single-signer spend is the degenerate FROST group", async () => {
    const secret =
      0x2b9f4d7e61c3a5082f6e4d1c9b7a5e3f1d2c4b6a8e0f9d7c5b3a1e2f4d6c8b0an;
    const gpk = cs.scalarMul(secret, GENERATOR);
    const sig = await frostSign(
      [1n],
      new Map([[1n, secret]]),
      gpk,
      KAT_MESSAGE,
      () => rand32(),
    );
    expect(await schnorrVerify(gpk, circuitSignature(sig), KAT_MESSAGE)).toBe(
      true,
    );
  });

  it("reproduces the pinned 2-of-3 KAT the Noir fixture verifies", async () => {
    const shares = dealerShares(GROUP_SECRET, A1, IDS);
    const gpk = cs.scalarMul(GROUP_SECRET, GENERATOR);
    const sig = await frostSign(
      [1n, 3n],
      shares,
      gpk,
      KAT_MESSAGE,
      (id, which) => fixedBytes(Number(id) * 2 + which),
    );
    const { r, z } = circuitSignature(sig);
    expect(gpk).toEqual(KAT_GPK);
    expect(r).toEqual(KAT_R);
    expect(z).toBe(KAT_Z);
  });

  it("derives the same binding factors whatever order the commitment list arrives in", async () => {
    const shares = dealerShares(GROUP_SECRET, A1, IDS);
    const gpk = cs.scalarMul(GROUP_SECRET, GENERATOR);
    const msg = encodeGrumpkinMessage(KAT_MESSAGE);
    const commitments: Commitment<AffinePoint>[] = [];
    for (const id of IDS) {
      const share = shares.get(id);
      if (share === undefined) throw new Error(`no share for signer ${id}`);
      const round = await commit(
        cs,
        id,
        share,
        fixedBytes(Number(id) * 2),
        fixedBytes(Number(id) * 2 + 1),
      );
      commitments.push(round.commitment);
    }
    const shuffled = [commitments[2], commitments[0], commitments[1]];
    for (const id of IDS) {
      expect(await cs.bindingFactor(gpk, msg, shuffled, id)).toBe(
        await cs.bindingFactor(gpk, msg, commitments, id),
      );
    }
  });

  it("names the cheating signer and refuses short or replayed share sets", async () => {
    const shares = dealerShares(GROUP_SECRET, A1, IDS);
    const gpk = cs.scalarMul(GROUP_SECRET, GENERATOR);
    const msg = encodeGrumpkinMessage(KAT_MESSAGE);
    const r1 = await commit(cs, 1n, shares.get(1n) ?? 0n, rand32(), rand32());
    const r2 = await commit(cs, 2n, shares.get(2n) ?? 0n, rand32(), rand32());
    const commitments = [r1.commitment, r2.commitment];
    const R = groupCommitment(
      cs,
      commitments,
      await bindingFactors(cs, gpk, msg, commitments),
    );
    const z1 = await signShare(
      cs,
      1n,
      r1.nonces,
      shares.get(1n) ?? 0n,
      gpk,
      msg,
      commitments,
    );
    const z2 = await signShare(
      cs,
      2n,
      r2.nonces,
      shares.get(2n) ?? 0n,
      gpk,
      msg,
      commitments,
    );
    const p1 = {
      id: 1n,
      z: z1,
      publicShare: cs.scalarMul(shares.get(1n) ?? 0n, GENERATOR),
    };
    const p2 = {
      id: 2n,
      z: z2,
      publicShare: cs.scalarMul(shares.get(2n) ?? 0n, GENERATOR),
    };
    await expect(
      coordinatorAggregate(
        cs,
        R,
        gpk,
        msg,
        commitments,
        [p1, { ...p2, z: modQ(z2 + 1n) }],
        2,
      ),
    ).rejects.toThrow(/signer 2 failed verification/);
    await expect(
      coordinatorAggregate(cs, R, gpk, msg, commitments, [p1, p1], 2),
    ).rejects.toThrow(/duplicate/);
    await expect(
      coordinatorAggregate(cs, R, gpk, msg, commitments, [p1], 2),
    ).rejects.toThrow(/below threshold/);
    await expect(
      signShare(cs, 1n, r1.nonces, shares.get(1n) ?? 0n, gpk, msg, commitments),
    ).rejects.toThrow(/nonce reused/);
    const sig = await coordinatorAggregate(
      cs,
      R,
      gpk,
      msg,
      commitments,
      [p1, p2],
      2,
    );
    expect(await schnorrVerify(gpk, circuitSignature(sig), KAT_MESSAGE)).toBe(
      true,
    );
    expect(
      await schnorrVerify(p1.publicShare, circuitSignature(sig), KAT_MESSAGE),
    ).toBe(false);
  });

  it("rejects identity, off-curve and duplicated commitments before hashing them", async () => {
    const gpk = cs.scalarMul(GROUP_SECRET, GENERATOR);
    const msg = encodeGrumpkinMessage(KAT_MESSAGE);
    const good = (await commit(cs, 1n, 5n, rand32(), rand32())).commitment;
    const other = (await commit(cs, 2n, 7n, rand32(), rand32())).commitment;
    await expect(
      bindingFactors(cs, gpk, msg, [good, { ...other, E: GRUMPKIN_IDENTITY }]),
    ).rejects.toThrow(/signer 2 binding commitment is the identity/);
    await expect(
      bindingFactors(cs, gpk, msg, [
        good,
        { ...other, D: { x: other.D.x, y: other.D.y + 1n } },
      ]),
    ).rejects.toThrow(/not on Grumpkin/);
    await expect(
      bindingFactors(cs, gpk, msg, [good, { ...other, id: 1n }]),
    ).rejects.toThrow(/appears twice/);
    await expect(
      bindingFactors(cs, gpk, msg, [good, { ...other, id: 0n }]),
    ).rejects.toThrow(/not in \[1, q\)/);
    await expect(
      bindingFactors(cs, { x: gpk.x, y: gpk.y + 1n }, msg, [good, other]),
    ).rejects.toThrow(/group public key/);
  });

  it("refuses a z the circuit cannot read instead of reducing it", () => {
    expect(() => circuitSignature({ R: GENERATOR, z: FR_MODULUS })).toThrow(
      FrostRangeError,
    );
    expect(() =>
      circuitSignature({ R: GENERATOR, z: GRUMPKIN_ORDER - 1n }),
    ).toThrow(FrostRangeError);
    expect(() => circuitSignature({ R: GENERATOR, z: 0n })).toThrow(
      GrumpkinFrostError,
    );
    expect(() => circuitSignature({ R: GRUMPKIN_IDENTITY, z: 1n })).toThrow(
      GrumpkinFrostError,
    );
  });

  it("group arithmetic agrees with the notev2 Grumpkin path and handles zero and q", async () => {
    expect(cs.scalarMul(0n, GENERATOR)).toEqual(GRUMPKIN_IDENTITY);
    expect(cs.scalarMul(GRUMPKIN_ORDER, GENERATOR)).toEqual(GRUMPKIN_IDENTITY);
    expect(cs.scalarMul(GRUMPKIN_ORDER + 2n, GENERATOR)).toEqual(
      cs.add(GENERATOR, GENERATOR),
    );
    expect(cs.add(GENERATOR, cs.negate(GENERATOR))).toEqual(GRUMPKIN_IDENTITY);
    expect(cs.add(GRUMPKIN_IDENTITY, GENERATOR)).toEqual(GENERATOR);
    const k =
      0x2b9f4d7e61c3a5082f6e4d1c9b7a5e3f1d2c4b6a8e0f9d7c5b3a1e2f4d6c8b0an;
    expect(cs.scalarMul(k, GENERATOR)).toEqual(await fixedBase(k));
    const p = await fixedBase(0x1234n);
    expect(cs.scalarMul(k, p)).toEqual(await mul(p, k));
  });
});
