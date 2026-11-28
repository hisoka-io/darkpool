import { describe, it, expect } from "vitest";
import {
  BASE8,
  pointEq,
  randScalar,
  scalarBaseMul,
  scalarMul,
  pointNeg,
  pointAdd,
  type Point,
} from "../../tss/bjj.js";
import { SCHNORR_DOMAIN } from "../../tss/index.js";
import { runDkg } from "../../unsafe-sim/index.js";
import { partialDecrypt, type Partial } from "../../threshold/compliance.js";
import {
  ChamberError,
  escrowKey,
  keyFromVerificationShares,
  provePossession,
  redistributeDeal,
  redistributeReceive,
  redistributedVerificationShare,
  twoChamberCek,
  verifyPossession,
  type Chamber,
} from "./twoChamber.js";

const hex = (v: bigint): string => "0x" + v.toString(16).padStart(64, "0");

async function partialsFor(
  quorum: bigint[],
  shares: ReadonlyMap<bigint, bigint>,
  ephPub: Point,
): Promise<Partial[]> {
  return Promise.all(
    quorum.map((id) => {
      const s = shares.get(id);
      if (s === undefined) throw new Error(`test: no share for ${id}`);
      return partialDecrypt(id, s, ephPub);
    }),
  );
}

async function chambers(): Promise<{
  committee: Chamber;
  committeeShares: Map<bigint, bigint>;
  guardians: Chamber;
  guardianShares: Map<bigint, bigint>;
}> {
  const c = await runDkg(5, 3, SCHNORR_DOMAIN);
  const g = await runDkg(5, 3, SCHNORR_DOMAIN);
  return {
    committee: { key: c.C, threshold: 3, verificationShares: c.V },
    committeeShares: c.shares,
    guardians: { key: g.C, threshold: 3, verificationShares: g.V },
    guardianShares: g.shares,
  };
}

describe("two-chamber escrow key T = C + G (experimental)", () => {
  it("KAT: CEK = (eph * (C + G)).x, pinned in the Noir parity test", () => {
    const t = escrowKey(scalarBaseMul(0x1234n), scalarBaseMul(0x5678n));
    expect(hex(t[0])).toBe(
      "0x11b415744ff6d8485df92f021efc64e7a96bb2719cea9d39880003f6ef7eb5a5",
    );
    expect(hex(t[1])).toBe(
      "0x1d159578127bdc2094696a0e8f8568c119a289579a47410a9fe75d8c82b01be7",
    );
    expect(hex(scalarMul(0x9abcn, t)[0])).toBe(
      "0x09d415fb089d5862038e2f65f5b10055110299606025cc0d987cf3ce50fc2869",
    );
  });

  it("both chambers together recover the encryptor's CEK; either chamber alone does not", async () => {
    const k = await chambers();
    const t = escrowKey(k.committee.key, k.guardians.key);
    const eph = randScalar();
    const ephPub = scalarMul(eph, BASE8);
    const encryptorCek = scalarMul(eph, t)[0];
    const cek = await twoChamberCek(
      ephPub,
      {
        chamber: k.committee,
        partials: await partialsFor([1n, 3n, 5n], k.committeeShares, ephPub),
      },
      {
        chamber: k.guardians,
        partials: await partialsFor([2n, 3n, 4n], k.guardianShares, ephPub),
      },
    );
    expect(cek).toBe(encryptorCek);
    expect(scalarMul(eph, k.committee.key)[0]).not.toBe(encryptorCek);
    expect(scalarMul(eph, k.guardians.key)[0]).not.toBe(encryptorCek);
  });

  it("a short guardian quorum stops the decryption even with a full committee", async () => {
    const k = await chambers();
    const ephPub = scalarMul(randScalar(), BASE8);
    await expect(
      twoChamberCek(
        ephPub,
        {
          chamber: k.committee,
          partials: await partialsFor(
            [1n, 2n, 3n, 4n, 5n],
            k.committeeShares,
            ephPub,
          ),
        },
        {
          chamber: k.guardians,
          partials: await partialsFor([1n, 2n], k.guardianShares, ephPub),
        },
      ),
    ).rejects.toThrow(/need >= 3/);
  });

  it("rejects T = identity (G = -C) and a rogue key without possession", async () => {
    const c = scalarBaseMul(0x1234n);
    expect(() => escrowKey(c, pointNeg(c))).toThrow(ChamberError);
    const g = scalarBaseMul(randScalar());
    const x = randScalar();
    const rogue = pointAdd(scalarBaseMul(x), pointNeg(g));
    expect(pointEq(escrowKey(rogue, g), scalarBaseMul(x))).toBe(true);
    expect(await verifyPossession(rogue, await provePossession(x))).toBe(false);
    const honest = randScalar();
    expect(
      await verifyPossession(
        scalarBaseMul(honest),
        await provePossession(honest),
      ),
    ).toBe(true);
  });

  it("redistribution to a new 4-of-7 committee keeps C and every CEK", async () => {
    const k = await chambers();
    const oldQuorum = [1n, 2n, 4n];
    const newIds = [11n, 12n, 13n, 14n, 15n, 16n, 17n];
    const dealings = oldQuorum.map((i) => {
      const s = k.committeeShares.get(i);
      if (s === undefined) throw new Error("test: missing share");
      return redistributeDeal(i, s, oldQuorum, newIds, 4);
    });
    const newShares = new Map<bigint, bigint>();
    const newV = new Map<bigint, Point>();
    for (const j of newIds) {
      newShares.set(
        j,
        redistributeReceive(
          j,
          dealings,
          oldQuorum,
          k.committee.verificationShares,
          4,
        ).share,
      );
      newV.set(j, redistributedVerificationShare(j, dealings));
      expect(
        pointEq(scalarBaseMul(newShares.get(j) ?? 0n), newV.get(j) ?? BASE8),
      ).toBe(true);
    }
    expect(
      pointEq(
        keyFromVerificationShares(newV, [11n, 13n, 15n, 17n]),
        k.committee.key,
      ),
    ).toBe(true);

    const eph = randScalar();
    const ephPub = scalarMul(eph, BASE8);
    const reshared: Chamber = {
      key: k.committee.key,
      threshold: 4,
      verificationShares: newV,
    };
    const cek = await twoChamberCek(
      ephPub,
      {
        chamber: reshared,
        partials: await partialsFor([12n, 14n, 16n, 17n], newShares, ephPub),
      },
      {
        chamber: k.guardians,
        partials: await partialsFor([1n, 2n, 3n], k.guardianShares, ephPub),
      },
    );
    expect(cek).toBe(
      scalarMul(eph, escrowKey(k.committee.key, k.guardians.key))[0],
    );
  });

  it("detects a dealer that changes the secret and a sub-share off its commitments", async () => {
    const k = await chambers();
    const oldQuorum = [1n, 2n, 3n];
    const newIds = [21n, 22n, 23n];
    const honest = oldQuorum.map((i) =>
      redistributeDeal(i, k.committeeShares.get(i) ?? 0n, oldQuorum, newIds, 2),
    );
    const shifted = redistributeDeal(
      2n,
      (k.committeeShares.get(2n) ?? 0n) + 1n,
      oldQuorum,
      newIds,
      2,
    );
    expect(() =>
      redistributeReceive(
        21n,
        [honest[0], shifted, honest[2]],
        oldQuorum,
        k.committee.verificationShares,
        2,
      ),
    ).toThrow(/weighted share/);
    const tampered = {
      ...honest[1],
      subShares: new Map(honest[1].subShares).set(22n, 7n),
    };
    expect(() =>
      redistributeReceive(
        22n,
        [honest[0], tampered, honest[2]],
        oldQuorum,
        k.committee.verificationShares,
        2,
      ),
    ).toThrow(/fails its commitments/);
    expect(() =>
      redistributeReceive(
        23n,
        [honest[0], honest[2]],
        oldQuorum,
        k.committee.verificationShares,
        2,
      ),
    ).toThrow(/missing/);
    const withheld = new Map(honest[1].subShares);
    withheld.delete(23n);
    expect(() =>
      redistributeReceive(
        23n,
        [honest[0], { ...honest[1], subShares: withheld }, honest[2]],
        oldQuorum,
        k.committee.verificationShares,
        2,
      ),
    ).toThrow(/sent no sub-share/);
  });

  it("old and new epoch shares cannot be mixed into one quorum", async () => {
    const k = await chambers();
    const oldQuorum = [1n, 2n, 3n];
    const newIds = [31n, 32n, 33n, 34n, 35n];
    const dealings = oldQuorum.map((i) =>
      redistributeDeal(i, k.committeeShares.get(i) ?? 0n, oldQuorum, newIds, 3),
    );
    const fresh = redistributeReceive(
      31n,
      dealings,
      oldQuorum,
      k.committee.verificationShares,
      3,
    );
    const mixed = new Map<bigint, Point>([
      [4n, k.committee.verificationShares.get(4n) ?? BASE8],
      [5n, k.committee.verificationShares.get(5n) ?? BASE8],
      [31n, scalarBaseMul(fresh.share)],
    ]);
    expect(
      pointEq(keyFromVerificationShares(mixed, [4n, 5n, 31n]), k.committee.key),
    ).toBe(false);
  });
});
