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
  verifySignatureShare,
} from "../frost/index.js";
import { tweakResponse } from "../keys/index.js";
import { ORDER_TWO, offSubgroup } from "./helpers/torsion.js";
import {
  AffinePoint,
  FR_MODULUS,
  GENERATOR,
  GRUMPKIN_ORDER,
  add,
  challenge,
  fixedBase,
  isOnCurve,
  mul,
  schnorrSign,
  schnorrVerify,
} from "../note/index.js";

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
    { nonces: NonceHandle<AffinePoint>; commitment: Commitment<AffinePoint> }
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
      z: await signShare(
        cs,
        id,
        round.nonces,
        share,
        gpk,
        msg,
        commitments,
        signers.length,
        [...shares.keys()],
      ),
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

// Group secret above r: the suite reduces it mod q.
const GROUP_SECRET = FR_MODULUS + 0x3039n;
const A1 = 0x1d2c3b4a5968778695a4b3c2d1e0f0e1d2c3b4a5968778695a4b3c2d1e0fn;
const IDS = [1n, 2n, 3n];
const KAT_MESSAGE = 0x0defn;

// From the Python model, which also checks that (R, z) is the single-signer signature for the summed nonce.
const KAT_GPK: AffinePoint = {
  x: 0x5073f97b9308fefff61a05b69537675f95f64df33fcca74b7389b29a294019bdn,
  y: 0x3fd1d5cf044ffebc5833b5e6bbf5c5d3607577ad72ffe85bfe232cf1bba0cd7bn,
};
const KAT_R: AffinePoint = {
  x: 0x563bbf2182493207d683abbacaf1986c79b00b6197f6471f8a21968ca08ca249n,
  y: 0x5757b1b3871d65821ee1513ffc7ad411d10128f60a5cef9862f3d50e7ccb173bn,
};
// The same quorum and nonces signing under gpk + KAT_TWEAK * G: z is the quorum's aggregate, zd = z + e * KAT_TWEAK.
const KAT_TWEAK = 0x7ean;
const KAT_TWEAKED = {
  key: {
    x: 0x4e671cc590f3590cb8b66ba0290eccd2f4e249e9c5a12f5dccde77e2ff368cb1n,
    y: 0x63868099ae76a47d04acc722c12874fd5890a6123fb3f4f2e9f5cc25dc65c725n,
  },
  R: {
    x: 0x179e7d077dff71bbd698ad257ffbb366c24f259a3cc6b69e8836d2518aac1037n,
    y: 0x1b4fa591950041b7e8bc8c1e439a9b339cb64fcf98c5883f63765f49a4277283n,
  },
  z: 0x056abcbeac24d0516528297ced6003bbd5af368b7699e0752bc73d6c509c9ff2n,
  zd: 0x0e069cd1bba9ce32c6296a3c2d4f8cdb8e2cf716ff2fddc601a3a155aeac67e5n,
};
const KAT_Z =
  0x0395d20eb9d1961c56985f17a5f021ab42c458fb6eff844897f7e95e68a16c83n;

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

  it("reproduces the pinned 2-of-3 KAT", async () => {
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

  it("is the single-signer signature for the same key and summed nonce, plain and under an address tweak", async () => {
    const shares = dealerShares(GROUP_SECRET, A1, IDS);
    const gpk = cs.scalarMul(GROUP_SECRET, GENERATOR);
    const msg = encodeGrumpkinMessage(KAT_MESSAGE);
    const random = (id: bigint, which: 0 | 1) =>
      fixedBytes(Number(id) * 2 + which);
    const tweaked = await add(gpk, await fixedBase(KAT_TWEAK));
    expect(tweaked).toEqual(KAT_TWEAKED.key);
    for (const [ra, key] of [
      [0n, gpk],
      [KAT_TWEAK, tweaked],
    ] as const) {
      let k = 0n;
      const rounds = [];
      for (const id of [1n, 3n])
        rounds.push(
          await commit(
            cs,
            id,
            shares.get(id) ?? 0n,
            random(id, 0),
            random(id, 1),
          ),
        );
      const rhos = await bindingFactors(
        cs,
        key,
        msg,
        rounds.map((r) => r.commitment),
      );
      for (const r of rounds)
        k = modQ(
          k + r.nonces.d + r.nonces.e * (rhos.get(r.commitment.id) ?? 0n),
        );
      const sig = await frostSign([1n, 3n], shares, key, KAT_MESSAGE, random);
      const e = await cs.challenge(sig.R, key, msg);
      expect(e).toBe(await challenge(sig.R, key, KAT_MESSAGE));
      const z = ra === 0n ? sig.z : tweakResponse(sig.z, e, ra);
      const single = await schnorrSign(modQ(GROUP_SECRET + ra), k, KAT_MESSAGE);
      expect({ r: sig.R, z }).toEqual(single);
      expect(await schnorrVerify(key, single, KAT_MESSAGE)).toBe(true);
      if (ra !== 0n) {
        expect(single).toEqual({ r: KAT_TWEAKED.R, z: KAT_TWEAKED.zd });
        expect(sig.z).toBe(KAT_TWEAKED.z);
        expect(
          await schnorrVerify(key, { r: sig.R, z: sig.z }, KAT_MESSAGE),
        ).toBe(false);
      }
    }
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
      2,
      IDS,
    );
    const z2 = await signShare(
      cs,
      2n,
      r2.nonces,
      shares.get(2n) ?? 0n,
      gpk,
      msg,
      commitments,
      2,
      IDS,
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
      signShare(
        cs,
        1n,
        r1.nonces,
        shares.get(1n) ?? 0n,
        gpk,
        msg,
        commitments,
        2,
        IDS,
      ),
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

  it("a signer answers only a list of at least the threshold that holds its own commitment once", async () => {
    const shares = dealerShares(GROUP_SECRET, A1, IDS);
    const gpk = cs.scalarMul(GROUP_SECRET, GENERATOR);
    const msg = encodeGrumpkinMessage(KAT_MESSAGE);
    const share1 = shares.get(1n) ?? 0n;
    const r1 = await commit(cs, 1n, share1, rand32(), rand32());
    const stale = await commit(cs, 1n, share1, rand32(), rand32());
    const r2 = await commit(cs, 2n, shares.get(2n) ?? 0n, rand32(), rand32());
    const c1 = r1.commitment;
    const c2 = r2.commitment;
    const sign = (id: bigint, list: Commitment<AffinePoint>[], t: number) =>
      signShare(cs, id, r1.nonces, share1, gpk, msg, list, t, IDS);
    const notOwn = /does not hold signer \d+'s own commitment/;
    await expect(sign(1n, [stale.commitment, c2], 2)).rejects.toThrow(notOwn);
    await expect(sign(1n, [{ ...c1, D: c2.D }, c2], 2)).rejects.toThrow(notOwn);
    await expect(sign(1n, [{ ...c1, E: c2.E }, c2], 2)).rejects.toThrow(notOwn);
    await expect(sign(2n, [c1, c2], 2)).rejects.toThrow(notOwn);
    await expect(sign(1n, [c2, { ...c2, id: 3n }], 2)).rejects.toThrow(notOwn);
    await expect(sign(1n, [c1], 2)).rejects.toThrow(/1 signers .* below thr/);
    await expect(sign(1n, [c1, c1], 2)).rejects.toThrow(/appears twice/);
    for (const t of [0, 1.5, Number.NaN])
      await expect(sign(1n, [c1, c2], t)).rejects.toThrow(/positive integer/);
    const z = await sign(1n, [c1, c2], 2);
    expect(
      await verifySignatureShare(
        cs,
        1n,
        z,
        cs.scalarMul(share1, GENERATOR),
        gpk,
        msg,
        [c1, c2],
      ),
    ).toBe(true);
  });

  it("a signer counts members of its own record only, and checks every element before it uses its nonces up", async () => {
    const shares = dealerShares(GROUP_SECRET, A1, IDS);
    const gpk = cs.scalarMul(GROUP_SECRET, GENERATOR);
    const msg = encodeGrumpkinMessage(KAT_MESSAGE);
    const share1 = shares.get(1n) ?? 0n;
    const r1 = await commit(cs, 1n, share1, rand32(), rand32());
    const c1 = r1.commitment;
    const listed = async (id: bigint) =>
      (await commit(cs, id, 7n, rand32(), rand32())).commitment;
    const [c2, c3, stranger, other] = await Promise.all(
      [2n, 3n, 900n, 901n].map(listed),
    );
    const sign = (
      list: Commitment<AffinePoint>[],
      t: number,
      members = IDS,
      key = gpk,
    ) => signShare(cs, 1n, r1.nonces, share1, key, msg, list, t, members);
    for (const [list, t, members, who] of [
      [[c1, stranger, other], 3, IDS, 900n],
      [[c1, c2, stranger], 2, IDS, 900n],
      [[c1, c2], 2, [1n, 3n], 2n],
      [[c1, c2], 2, [2n, 3n], 1n],
      [[c1, c2], 2, [], 1n],
    ] as const)
      await expect(sign([...list], t, [...members])).rejects.toThrow(
        `signer ${who} in the commitment list is no member of the group`,
      );
    for (const bad of [GRUMPKIN_IDENTITY, ORDER_TWO, offSubgroup(c2.D)]) {
      for (const c of [
        { ...c2, D: bad },
        { ...c2, E: bad },
      ])
        await expect(sign([c1, c, c3], 2)).rejects.toThrow(
          /commitment of signer 2 is not a valid group element/,
        );
      await expect(sign([c1, c2], 2, IDS, bad)).rejects.toThrow(
        /signing key is not a valid group element/,
      );
    }
    expect(await sign([c1, c2, c3], 3)).toBeTypeOf("bigint");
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
    ).rejects.toThrow(/not on Jubjub/);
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
    expect(() => circuitSignature({ R: GENERATOR, z: GRUMPKIN_ORDER })).toThrow(
      FrostRangeError,
    );
    expect(circuitSignature({ R: GENERATOR, z: GRUMPKIN_ORDER - 1n })).toEqual({
      r: GENERATOR,
      z: GRUMPKIN_ORDER - 1n,
    });
    expect(() => circuitSignature({ R: GENERATOR, z: 0n })).toThrow(
      GrumpkinFrostError,
    );
    expect(() => circuitSignature({ R: GRUMPKIN_IDENTITY, z: 1n })).toThrow(
      GrumpkinFrostError,
    );
    expect(() =>
      circuitSignature({ R: offSubgroup(GENERATOR), z: 1n }),
    ).toThrow(/outside the prime-order subgroup/);
  });

  it("refuses a commitment, a group key, a public share and an R outside the prime-order subgroup", async () => {
    const shares = dealerShares(GROUP_SECRET, A1, IDS);
    const gpk = cs.scalarMul(GROUP_SECRET, GENERATOR);
    const msg = encodeGrumpkinMessage(KAT_MESSAGE);
    expect(isOnCurve(ORDER_TWO)).toBe(true);
    const r1 = await commit(cs, 1n, shares.get(1n) ?? 0n, rand32(), rand32());
    const r2 = await commit(cs, 2n, shares.get(2n) ?? 0n, rand32(), rand32());
    const commitments = [r1.commitment, r2.commitment];
    for (const bad of [
      { ...r2.commitment, D: offSubgroup(r2.commitment.D) },
      { ...r2.commitment, E: offSubgroup(r2.commitment.E) },
      { ...r2.commitment, D: ORDER_TWO },
    ]) {
      expect(isOnCurve(bad.D) && isOnCurve(bad.E)).toBe(true);
      await expect(
        bindingFactors(cs, gpk, msg, [r1.commitment, bad]),
      ).rejects.toThrow(
        /signer 2 (hiding|binding) commitment .* outside the prime-order subgroup/,
      );
      const rhos = await bindingFactors(cs, gpk, msg, commitments);
      expect(() => groupCommitment(cs, [r1.commitment, bad], rhos)).toThrow(
        /commitment of signer 2 is not a valid group element/,
      );
    }
    await expect(
      bindingFactors(cs, offSubgroup(gpk), msg, commitments),
    ).rejects.toThrow(/group public key .* outside the prime-order subgroup/);
    const R = groupCommitment(
      cs,
      commitments,
      await bindingFactors(cs, gpk, msg, commitments),
    );
    const partial = async (
      id: bigint,
      round: { nonces: NonceHandle<AffinePoint> },
    ): Promise<{ id: bigint; z: bigint; publicShare: AffinePoint }> => ({
      id,
      z: await signShare(
        cs,
        id,
        round.nonces,
        shares.get(id) ?? 0n,
        gpk,
        msg,
        commitments,
        2,
        IDS,
      ),
      publicShare: cs.scalarMul(shares.get(id) ?? 0n, GENERATOR),
    });
    const p1 = await partial(1n, r1);
    const p2 = await partial(2n, r2);
    for (const publicShare of [
      offSubgroup(p2.publicShare),
      ORDER_TWO,
      GRUMPKIN_IDENTITY,
    ]) {
      expect(
        await verifySignatureShare(
          cs,
          2n,
          p2.z,
          publicShare,
          gpk,
          msg,
          commitments,
        ),
      ).toBe(false);
      await expect(
        coordinatorAggregate(
          cs,
          R,
          gpk,
          msg,
          commitments,
          [p1, { ...p2, publicShare }],
          2,
        ),
      ).rejects.toThrow(/signer 2 failed verification/);
    }
    const sig = await coordinatorAggregate(
      cs,
      R,
      gpk,
      msg,
      commitments,
      [p1, p2],
      2,
    );
    expect(await verify(cs, gpk, msg, sig)).toBe(true);
    expect(await verify(cs, offSubgroup(gpk), msg, sig)).toBe(false);
    expect(await verify(cs, gpk, msg, { ...sig, R: offSubgroup(sig.R) })).toBe(
      false,
    );
    expect(await verify(cs, gpk, msg, { ...sig, R: GRUMPKIN_IDENTITY })).toBe(
      false,
    );
  });

  it("group arithmetic agrees with the note Grumpkin path and handles zero and q", async () => {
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
