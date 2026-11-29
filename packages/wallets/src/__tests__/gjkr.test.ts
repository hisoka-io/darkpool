import { describe, it, expect } from "vitest";
import { inCurve } from "@zk-kit/baby-jubjub";
import {
  BASE8,
  IDENTITY,
  scalarMul,
  scalarBaseMul,
  pointEq,
  inSubgroupNonId,
  modSub,
  randScalar,
  polyEval,
  interpolateAtZero,
  SCHNORR_DOMAIN,
} from "../tss/index.js";
import {
  getH,
  pedersenCommit,
  pedersenVerifyShare,
  runGjkrDkg,
  isValidFeldmanComplaint,
  reconstructDealerPolynomial,
  DualShare,
} from "../tss/gjkr.js";
import { feldmanCommit } from "../tss/vss.js";
import {
  partialDecrypt,
  combine,
  thresholdCek,
  Partial,
} from "../threshold/index.js";

const CONTEXT = SCHNORR_DOMAIN;

async function partialsFor(
  quorum: bigint[],
  shares: Map<bigint, bigint>,
  ephPub: [bigint, bigint],
): Promise<Partial[]> {
  return Promise.all(
    quorum.map((id) => partialDecrypt(id, shares.get(id)!, ephPub)),
  );
}

describe("gjkr: nothing-up-my-sleeve second generator H", () => {
  it("is on-curve, prime-order, and distinct from the identity and Base8", async () => {
    const H = await getH();
    expect(inCurve(H)).toBe(true);
    expect(inSubgroupNonId(H)).toBe(true);
    expect(pointEq(H, IDENTITY)).toBe(false);
    expect(pointEq(H, BASE8)).toBe(false);
  });

  it("is memoized: getH returns the same cached point", async () => {
    expect(pointEq(await getH(), await getH())).toBe(true);
  });
});

describe("gjkr: Pedersen dual-share commitments", () => {
  it("accept a correct dual share and reject either coordinate tampered", async () => {
    const t = 3;
    const aCoeffs = Array.from({ length: t }, () => randScalar());
    const bCoeffs = Array.from({ length: t }, () => randScalar());
    const commitments = await pedersenCommit(aCoeffs, bCoeffs);
    for (let i = 1; i <= 5; i++) {
      const id = BigInt(i);
      const f = polyEval(aCoeffs, id);
      const fPrime = polyEval(bCoeffs, id);
      expect(await pedersenVerifyShare(id, f, fPrime, commitments)).toBe(true);
      expect(
        await pedersenVerifyShare(id, modSub(f + 1n), fPrime, commitments),
      ).toBe(false);
      expect(
        await pedersenVerifyShare(id, f, modSub(fPrime + 1n), commitments),
      ).toBe(false);
    }
  });
});

describe("gjkr: full (3,5) DKG", () => {
  it("produces C == reconstructed_c*Base8 and every share verifies", async () => {
    const { C, shares, V, qual } = await runGjkrDkg(5, 3, CONTEXT);
    expect(qual.length).toBe(5);

    const c = interpolateAtZero(shares, [1n, 2n, 3n]);
    expect(pointEq(scalarBaseMul(c), C)).toBe(true);
    expect(interpolateAtZero(shares, [2n, 4n, 5n])).toBe(c);

    for (const [id, s] of shares) {
      expect(pointEq(V.get(id)!, scalarBaseMul(s))).toBe(true);
    }
  });

  it("disqualifies a dealer that deals a bad Pedersen share, and C stays consistent over the reduced QUAL", async () => {
    const good = await runGjkrDkg(5, 3, CONTEXT);
    expect(good.qual.length).toBe(5);

    const bad = await runGjkrDkg(5, 3, CONTEXT, {
      badShareDealers: new Set([2n]),
    });
    expect(bad.qual).not.toContain(2n);
    expect(bad.qual.length).toBe(4);
    const c = interpolateAtZero(bad.shares, [1n, 3n, 4n]);
    expect(pointEq(scalarBaseMul(c), bad.C)).toBe(true);
  });
});

describe("gjkr: complaint rounds", () => {
  it("a false complainer in a 2-of-3 group disqualifies no dealer and reconstructs no honest secret", async () => {
    const r = await runGjkrDkg(3, 2, CONTEXT, {
      falseComplainers: new Set([3n]),
    });
    expect(r.disqualified).toEqual([]);
    expect(r.qual).toEqual([1n, 2n, 3n]);
    // Member 3 holds z_3; had z_1 and z_2 been reconstructed in public it would hold the group secret.
    expect([...r.reconstructed.keys()]).toEqual([]);
    const c = interpolateAtZero(r.shares, [1n, 2n]);
    expect(pointEq(scalarBaseMul(c), r.C)).toBe(true);
  });

  it("a QUAL dealer with bad Feldman commitments is reconstructed, not allowed to abort, and C stays consistent", async () => {
    const r = await runGjkrDkg(5, 3, CONTEXT, {
      badFeldmanDealers: new Set([2n]),
    });
    expect(r.qual).toEqual([1n, 2n, 3n, 4n, 5n]);
    expect([...r.reconstructed.keys()]).toEqual([2n]);
    const c = interpolateAtZero(r.shares, [1n, 3n, 5n]);
    expect(pointEq(scalarBaseMul(c), r.C)).toBe(true);
    for (const [id, s] of r.shares)
      expect(pointEq(r.V.get(id)!, scalarBaseMul(s))).toBe(true);
  });

  it("a QUAL dealer with a wrong non-constant Feldman coefficient and a valid PoP is reconstructed through the members' complaints", async () => {
    const r = await runGjkrDkg(5, 3, CONTEXT, {
      badFeldmanTailDealers: new Set([4n]),
    });
    expect(r.qual).toEqual([1n, 2n, 3n, 4n, 5n]);
    expect(r.disqualified).toEqual([]);
    expect([...r.reconstructed.keys()]).toEqual([4n]);
    const c = interpolateAtZero(r.shares, [2n, 3n, 5n]);
    expect(pointEq(scalarBaseMul(c), r.C)).toBe(true);
    expect(interpolateAtZero(r.shares, [1n, 4n, 5n])).toBe(c);
    for (const [id, s] of r.shares)
      expect(pointEq(r.V.get(id)!, scalarBaseMul(s))).toBe(true);
  });

  it("isValidFeldmanComplaint accepts only a Pedersen-valid share that fails Feldman", async () => {
    const t = 3;
    const a = Array.from({ length: t }, () => randScalar());
    const b = Array.from({ length: t }, () => randScalar());
    const pedersen = await pedersenCommit(a, b);
    const feldman = feldmanCommit(a);
    const tampered = [feldman[0], feldman[1], scalarBaseMul(randScalar())];
    const share: DualShare = { f: polyEval(a, 4n), fPrime: polyEval(b, 4n) };
    const forged: DualShare = { f: modSub(share.f + 1n), fPrime: share.fPrime };
    expect(await isValidFeldmanComplaint(4n, share, pedersen, feldman)).toBe(
      false,
    );
    expect(await isValidFeldmanComplaint(4n, forged, pedersen, feldman)).toBe(
      false,
    );
    expect(await isValidFeldmanComplaint(4n, share, pedersen, tampered)).toBe(
      true,
    );
    expect(
      await isValidFeldmanComplaint(4n, share, pedersen, feldman.slice(0, 2)),
    ).toBe(true);
  });

  it("reconstructDealerPolynomial ignores reveals that fail Pedersen and needs t valid ones", async () => {
    const t = 3;
    const a = Array.from({ length: t }, () => randScalar());
    const b = Array.from({ length: t }, () => randScalar());
    const pedersen = await pedersenCommit(a, b);
    const reveal = (j: bigint): DualShare => ({
      f: polyEval(a, j),
      fPrime: polyEval(b, j),
    });
    const revealed = new Map<bigint, DualShare>([
      [1n, { f: modSub(reveal(1n).f + 1n), fPrime: reveal(1n).fPrime }],
      [2n, reveal(2n)],
      [4n, reveal(4n)],
      [5n, reveal(5n)],
    ]);
    expect(await reconstructDealerPolynomial(revealed, pedersen, t)).toEqual(a);
    revealed.delete(5n);
    await expect(
      reconstructDealerPolynomial(revealed, pedersen, t),
    ).rejects.toThrow(/needs 3 Pedersen-valid reveals, got 2/);
  });
});

describe("gjkr: threshold-compliance parity", () => {
  it("combine over GJKR shares reproduces the single-key CEK (c*eph).x across quorums", async () => {
    const { C, shares, V } = await runGjkrDkg(5, 3, CONTEXT);
    const c = interpolateAtZero(shares, [1n, 2n, 3n]);

    const eph = randScalar();
    const ephPub = scalarMul(eph, BASE8);
    const encryptorCek = scalarMul(eph, C)[0];

    for (const quorum of [
      [1n, 2n, 3n],
      [2n, 4n, 5n],
      [1n, 4n, 5n],
    ]) {
      const S = await combine(
        ephPub,
        await partialsFor(quorum, shares, ephPub),
        V,
        3,
      );
      expect(pointEq(S, scalarMul(c, ephPub))).toBe(true);
      expect(S[0]).toBe(encryptorCek);
      const cek = await thresholdCek(
        ephPub,
        await partialsFor(quorum, shares, ephPub),
        V,
        3,
      );
      expect(cek.toBigInt()).toBe(encryptorCek);
    }
  });

  it("rejects one valid partial repeated t times (dedup by id before the count gate)", async () => {
    const { shares, V } = await runGjkrDkg(5, 3, CONTEXT);
    const eph = randScalar();
    const ephPub = scalarMul(eph, BASE8);
    const p1 = await partialDecrypt(1n, shares.get(1n)!, ephPub);
    await expect(combine(ephPub, [p1, p1, p1], V, 3)).rejects.toThrow(
      /valid partials/i,
    );
  });
});
