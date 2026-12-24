import { FpLegendre } from "@noble/curves/abstract/modular";
import { jubjub } from "@noble/curves/jubjub";
import { concat, keccak256, toUtf8Bytes } from "ethers";
import { describe, it, expect } from "vitest";
import { Fr } from "../crypto/fields.js";
import {
  Commitment,
  DealerSecret,
  FROST_TAG,
  FeldmanReveal,
  GJKR_H,
  GRUMPKIN_IDENTITY,
  GjkrError,
  GjkrKeyShare,
  NonceHandle,
  PedersenDeal,
  ShareSend,
  bindingFactors,
  circuitSignature,
  commit,
  coordinatorAggregate,
  encodeGrumpkinMessage,
  evalInExponent,
  gjkrDeal,
  gjkrFinalize,
  gjkrQualify,
  gjkrReveal,
  gjkrVerifyPedersenShare,
  gjkrVerifyPop,
  gjkrVerifyReveal,
  groupCommitment,
  grumpkinCiphersuite as cs,
  randomGrumpkinScalar,
  signShare,
} from "../frost/index.js";
import {
  AffinePoint,
  FR_MODULUS,
  GENERATOR,
  GRUMPKIN_ORDER,
  isOnCurve,
  isValidKey,
  schnorrVerify,
  taggedHash,
} from "../note/index.js";
import { offSubgroup, ORDER_TWO } from "./helpers/torsion.js";

/** The sum of `points`, in arithmetic that checks no subgroup. */
function rawSum(points: readonly AffinePoint[]): AffinePoint {
  const { x, y } = points
    .map((p) => jubjub.ExtendedPoint.fromAffine({ x: p.y, y: p.x }))
    .reduce((a, b) => a.add(b))
    .toAffine();
  return { x: y, y: x };
}

const CONTEXT = 0x6a6b7cn;
const PARTICIPANTS = [1n, 2n, 3n];
const T = 2;

function rand32(): Uint8Array {
  const b = new Uint8Array(32);
  globalThis.crypto.getRandomValues(b);
  return b;
}

interface Run {
  deals: PedersenDeal[];
  secrets: Map<bigint, DealerSecret>;
}

function phase1(): Run {
  const deals: PedersenDeal[] = [];
  const secrets = new Map<bigint, DealerSecret>();
  for (const id of PARTICIPANTS) {
    const { deal, secret } = gjkrDeal(id, PARTICIPANTS, T);
    deals.push(deal);
    secrets.set(id, secret);
  }
  return { deals, secrets };
}

function complaintsOf(deals: PedersenDeal[]): Map<bigint, bigint[]> {
  const out = new Map<bigint, bigint[]>();
  for (const deal of deals) {
    const against = PARTICIPANTS.filter((j) => {
      const send = deal.shares.get(j);
      return (
        send === undefined ||
        !gjkrVerifyPedersenShare(j, send, deal.pedersen, T)
      );
    });
    if (against.length > 0) out.set(deal.dealer, against);
  }
  return out;
}

async function finalizeAll(
  deals: PedersenDeal[],
  qual: bigint[],
  reveals: FeldmanReveal[],
): Promise<GjkrKeyShare[]> {
  const out: GjkrKeyShare[] = [];
  for (const j of PARTICIPANTS) {
    const received = new Map<bigint, bigint>();
    for (const deal of deals) {
      const send = deal.shares.get(j);
      if (send !== undefined) received.set(deal.dealer, send.s);
    }
    out.push(
      await gjkrFinalize(j, PARTICIPANTS, T, qual, received, reveals, CONTEXT),
    );
  }
  return out;
}

async function frostSign(
  keys: GjkrKeyShare[],
  signers: bigint[],
  m: bigint,
): Promise<{ R: AffinePoint; z: bigint }> {
  const msg = encodeGrumpkinMessage(m);
  const gpk = keys[0].groupKey;
  const rounds = new Map<
    bigint,
    { nonces: NonceHandle<AffinePoint>; commitment: Commitment<AffinePoint> }
  >();
  for (const id of signers) {
    const key = keys.find((k) => k.id === id);
    if (key === undefined) throw new Error(`no key for ${id}`);
    rounds.set(id, await commit(cs, id, key.share, rand32(), rand32()));
  }
  const commitments = [...rounds.values()].map((r) => r.commitment);
  const R = groupCommitment(
    cs,
    commitments,
    await bindingFactors(cs, gpk, msg, commitments),
  );
  const partials = [];
  for (const id of signers) {
    const key = keys.find((k) => k.id === id);
    const round = rounds.get(id);
    const publicShare = keys[0].verifyingShares.get(id);
    if (key === undefined || round === undefined || publicShare === undefined)
      throw new Error(`signer ${id} lost its state`);
    partials.push({
      id,
      z: await signShare(
        cs,
        id,
        round.nonces,
        key.share,
        gpk,
        msg,
        commitments,
        T,
        [...key.verifyingShares.keys()],
      ),
      publicShare,
    });
  }
  return coordinatorAggregate(cs, R, gpk, msg, commitments, partials, T);
}

describe("GJKR DKG on Grumpkin", () => {
  it("pins H as the try-and-increment point of its label: a key, distinct from the generator", () => {
    const { a, d, Fp } = jubjub.CURVE;
    let derived: AffinePoint | null = null;
    for (let counter = 0; derived === null; counter++) {
      const x =
        BigInt(
          keccak256(
            concat([toUtf8Bytes("hisoka.howl.gjkr.h"), Uint8Array.of(counter)]),
          ),
        ) % FR_MODULUS;
      const ex2 = Fp.div(
        Fp.sub(1n, Fp.sqr(x)),
        Fp.sub(a, Fp.mul(d, Fp.sqr(x))),
      );
      if (FpLegendre(Fp, ex2) !== 1) continue;
      const root = Fp.sqrt(ex2);
      const even = (root & 1n) === 0n ? root : Fp.neg(root);
      const h = jubjub.ExtendedPoint.fromAffine({ x: even, y: x })
        .multiply(8n)
        .toAffine();
      derived = { x: h.y, y: h.x };
      expect(counter).toBe(1);
    }
    expect(GJKR_H).toEqual(derived);
    expect(isValidKey(GJKR_H)).toBe(true);
    expect(cs.eq(GJKR_H, GENERATOR)).toBe(false);
  });

  it("refuses Pedersen and Feldman vectors holding the identity or a point outside the prime-order subgroup", async () => {
    // A dealer whose second commitment is the identity deals a constant: every share verifies against the equation.
    const a0 = randomGrumpkinScalar();
    const b0 = randomGrumpkinScalar();
    const flat = [
      cs.add(cs.scalarMul(a0, GENERATOR), cs.scalarMul(b0, GJKR_H)),
      GRUMPKIN_IDENTITY,
    ];
    expect(
      cs.eq(
        cs.add(cs.scalarMul(a0, GENERATOR), cs.scalarMul(b0, GJKR_H)),
        evalInExponent(flat, 2n),
      ),
    ).toBe(true);
    expect(gjkrVerifyPedersenShare(2n, { s: a0, sPrime: b0 }, flat, T)).toBe(
      false,
    );
    // Commitments shifted by the point of order 2 still satisfy the equation for odd recipients only.
    const { deals, secrets } = phase1();
    const d = deals[0];
    const shifted = d.pedersen.map(offSubgroup);
    expect(shifted.every(isOnCurve)).toBe(true);
    const odd = d.shares.get(1n);
    if (odd === undefined) throw new Error("no share");
    expect(
      cs.eq(
        cs.add(
          cs.scalarMul(odd.s, GENERATOR),
          cs.scalarMul(odd.sPrime, GJKR_H),
        ),
        rawSum(shifted),
      ),
    ).toBe(true);
    for (const bad of [shifted, [d.pedersen[0], ORDER_TWO]])
      expect(() => evalInExponent(bad, 1n)).toThrow(
        /commitment \d is outside the prime-order subgroup/,
      );
    expect(gjkrVerifyPedersenShare(1n, odd, shifted, T)).toBe(false);
    expect(
      gjkrQualify(
        [{ ...d, pedersen: shifted }, deals[1], deals[2]],
        T,
        new Map(),
        new Map(),
      ),
    ).toEqual([2n, 3n]);

    // The same shift in a reveal, with a proof of possession whose challenge is odd so the shift cancels there too.
    const secret = secrets.get(1n);
    if (secret === undefined) throw new Error("lost secret");
    const feldman = secret.a.map((ak) =>
      offSubgroup(cs.scalarMul(ak, GENERATOR)),
    );
    let forged: FeldmanReveal | null = null;
    while (forged === null) {
      const k = randomGrumpkinScalar();
      const R = offSubgroup(cs.scalarMul(k, GENERATOR));
      const e =
        (
          await taggedHash(
            FROST_TAG.POP,
            [1n, CONTEXT, feldman[0].x, feldman[0].y, R.x, R.y].map(
              (v) => new Fr(v),
            ),
          )
        ).toBigInt() % GRUMPKIN_ORDER;
      if ((e & 1n) === 0n) continue;
      const z = (k + e * secret.a[0]) % GRUMPKIN_ORDER;
      expect(
        cs.eq(
          cs.scalarMul(z, GENERATOR),
          cs.add(R, cs.scalarMul(e, feldman[0])),
        ),
      ).toBe(true);
      forged = { dealer: 1n, feldman, pop: { R, z } };
    }
    expect(await gjkrVerifyPop(forged, T, CONTEXT)).toBe(false);
    const honest = await gjkrReveal(secret, CONTEXT);
    expect(await gjkrVerifyPop(honest, T, CONTEXT)).toBe(true);
    expect(
      await gjkrVerifyPop(
        { ...honest, pop: { ...honest.pop, R: GRUMPKIN_IDENTITY } },
        T,
        CONTEXT,
      ),
    ).toBe(false);
    expect(
      await gjkrVerifyPop(
        {
          ...honest,
          feldman: [honest.feldman[0], GRUMPKIN_IDENTITY],
        },
        T,
        CONTEXT,
      ),
    ).toBe(false);
  });

  it("2-of-3: every party agrees on the group key and any pair signs for the circuit", async () => {
    const { deals, secrets } = phase1();
    const qual = gjkrQualify(deals, T, complaintsOf(deals), new Map());
    expect(qual).toEqual(PARTICIPANTS);
    const reveals: FeldmanReveal[] = [];
    for (const id of qual) {
      const secret = secrets.get(id);
      if (secret === undefined) throw new Error("lost secret");
      reveals.push(await gjkrReveal(secret, CONTEXT));
    }
    const keys = await finalizeAll(deals, qual, reveals);
    for (const k of keys) {
      expect(k.groupKey).toEqual(keys[0].groupKey);
      expect(k.verifyingShares).toEqual(keys[0].verifyingShares);
      expect(cs.scalarMul(k.share, GENERATOR)).toEqual(
        k.verifyingShares.get(k.id),
      );
    }
    let a0 = 0n;
    for (const s of secrets.values()) a0 = (a0 + s.a[0]) % GRUMPKIN_ORDER;
    expect(cs.scalarMul(a0, GENERATOR)).toEqual(keys[0].groupKey);
    for (const pair of [
      [1n, 2n],
      [1n, 3n],
      [2n, 3n],
    ]) {
      const sig = await frostSign(keys, pair, 0x0defn);
      expect(
        await schnorrVerify(keys[0].groupKey, circuitSignature(sig), 0x0defn),
      ).toBe(true);
    }
  });

  it("a dealer with a bad share and no valid answer drops out of QUAL; the rest still sign", async () => {
    const { deals, secrets } = phase1();
    const cheat = deals[1];
    const victim = cheat.shares.get(3n);
    if (victim === undefined) throw new Error("no share");
    const tampered = new Map(cheat.shares);
    tampered.set(3n, {
      s: (victim.s + 1n) % GRUMPKIN_ORDER,
      sPrime: victim.sPrime,
    });
    deals[1] = { ...cheat, shares: tampered };
    const complaints = complaintsOf(deals);
    expect(complaints.get(2n)).toEqual([3n]);
    expect(
      gjkrQualify(
        deals,
        T,
        complaints,
        new Map([[2n, new Map([[3n, tampered.get(3n) ?? victim]])]]),
      ),
    ).toEqual([1n, 3n]);
    const qualHonestAnswer = gjkrQualify(
      deals,
      T,
      complaints,
      new Map([[2n, new Map([[3n, victim]])]]),
    );
    expect(qualHonestAnswer).toEqual(PARTICIPANTS);
    const qual = gjkrQualify(deals, T, complaints, new Map());
    expect(qual).toEqual([1n, 3n]);
    const reveals = await Promise.all(
      qual.map((id) => {
        const s = secrets.get(id);
        if (s === undefined) throw new Error("lost secret");
        return gjkrReveal(s, CONTEXT);
      }),
    );
    const keys = await finalizeAll(deals, qual, reveals);
    const sig = await frostSign(keys, [2n, 3n], 0x77n);
    expect(
      await schnorrVerify(keys[0].groupKey, circuitSignature(sig), 0x77n),
    ).toBe(true);
  });

  it("a phase-2 reveal off the Pedersen polynomial or with a forged PoP aborts naming the dealer", async () => {
    const { deals, secrets } = phase1();
    const qual = gjkrQualify(deals, T, complaintsOf(deals), new Map());
    const reveals: FeldmanReveal[] = [];
    for (const id of qual) {
      const s = secrets.get(id);
      if (s === undefined) throw new Error("lost secret");
      reveals.push(await gjkrReveal(s, CONTEXT));
    }
    const shifted = [...reveals];
    shifted[2] = {
      ...reveals[2],
      feldman: [
        cs.add(reveals[2].feldman[0], GENERATOR),
        reveals[2].feldman[1],
      ],
    };
    await expect(finalizeAll(deals, qual, shifted)).rejects.toThrow(
      /QUAL dealer 3 phase-2 reveal fails/,
    );
    const swapped = [...reveals];
    swapped[2] = await gjkrReveal(
      gjkrDeal(3n, PARTICIPANTS, T).secret,
      CONTEXT,
    );
    await expect(finalizeAll(deals, qual, swapped)).rejects.toThrow(
      /QUAL dealer 3 phase-2 reveal fails/,
    );
    const forged = [...reveals];
    forged[0] = {
      ...reveals[0],
      pop: { R: reveals[0].pop.R, z: (reveals[0].pop.z + 1n) % GRUMPKIN_ORDER },
    };
    await expect(finalizeAll(deals, qual, forged)).rejects.toThrow(
      /QUAL dealer 1 phase-2 reveal fails/,
    );
    const s1 = deals[0].shares.get(1n)?.s ?? 0n;
    expect(await gjkrVerifyReveal(1n, s1, reveals[0], T, CONTEXT + 1n)).toBe(
      false,
    );
    await expect(finalizeAll(deals, qual, reveals.slice(0, 2))).rejects.toThrow(
      /QUAL dealer 3 sent no phase-2 reveal/,
    );
    await expect(
      finalizeAll(deals, qual, [...reveals, reveals[0]]),
    ).rejects.toThrow(/revealed twice/);
  });

  it("refuses malformed broadcasts and parameters", () => {
    const { deals } = phase1();
    const d = deals[0];
    const send = d.shares.get(2n);
    if (send === undefined) throw new Error("no share");
    expect(gjkrVerifyPedersenShare(2n, send, d.pedersen, T)).toBe(true);
    expect(gjkrVerifyPedersenShare(2n, send, d.pedersen.slice(0, 1), T)).toBe(
      false,
    );
    expect(
      gjkrVerifyPedersenShare(2n, send, [{ x: 0n, y: 0n }, d.pedersen[1]], T),
    ).toBe(false);
    expect(
      gjkrVerifyPedersenShare(
        2n,
        { s: send.s + GRUMPKIN_ORDER, sPrime: send.sPrime },
        d.pedersen,
        T,
      ),
    ).toBe(false);
    expect(
      gjkrQualify(
        [{ ...d, pedersen: [d.pedersen[0]] }, deals[1]],
        T,
        new Map(),
        new Map(),
      ),
    ).toEqual([2n]);
    expect(gjkrQualify(deals, T, new Map([[1n, [2n, 3n]]]), new Map())).toEqual(
      [2n, 3n],
    );
    const answered = new Map<bigint, ShareSend>();
    for (const j of [2n, 3n]) {
      const pair = d.shares.get(j);
      if (pair === undefined) throw new Error("no share");
      answered.set(j, pair);
    }
    expect(
      gjkrQualify(
        deals,
        T,
        new Map([[1n, [2n, 3n]]]),
        new Map([[1n, answered]]),
      ),
    ).toEqual([2n, 3n]);
    expect(
      gjkrQualify(deals, T, new Map([[1n, [2n]]]), new Map([[1n, answered]])),
    ).toEqual(PARTICIPANTS);
    expect(
      gjkrQualify(
        deals,
        T,
        new Map([[1n, [2n, 2n]]]),
        new Map([[1n, answered]]),
      ),
    ).toEqual(PARTICIPANTS);
    expect(
      gjkrVerifyPedersenShare(2n, send, [...d.pedersen, { x: 0n, y: 0n }], T),
    ).toBe(false);
    expect(() => gjkrDeal(1n, PARTICIPANTS, 4)).toThrow(GjkrError);
    expect(() => gjkrDeal(1n, [1n, 1n, 2n], 2)).toThrow(/appears twice/);
    expect(() => gjkrDeal(4n, PARTICIPANTS, 2)).toThrow(/not a participant/);
    expect(() => gjkrDeal(1n, [0n, 1n], 1)).toThrow(/not in \[1, q\)/);
  });
});
