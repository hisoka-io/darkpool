import { describe, it, expect } from "vitest";
import {
  Commitment,
  DealerSecret,
  FeldmanReveal,
  GJKR_H,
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
  gjkrDeal,
  gjkrFinalize,
  gjkrQualify,
  gjkrReveal,
  gjkrVerifyPedersenShare,
  gjkrVerifyReveal,
  groupCommitment,
  grumpkinCiphersuite as cs,
  signShare,
} from "../frost/index.js";
import {
  AffinePoint,
  GENERATOR,
  GRUMPKIN_ORDER,
  isOnCurve,
  schnorrVerify,
} from "../notev2/index.js";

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
    { nonces: NonceHandle; commitment: Commitment<AffinePoint> }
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
      ),
      publicShare,
    });
  }
  return coordinatorAggregate(cs, R, gpk, msg, commitments, partials, T);
}

describe("GJKR DKG on Grumpkin", () => {
  it("pins H on Grumpkin, distinct from the generator", () => {
    expect(isOnCurve(GJKR_H)).toBe(true);
    expect(cs.eq(GJKR_H, GENERATOR)).toBe(false);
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
