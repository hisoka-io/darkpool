import { describe, it, expect, beforeAll } from "vitest";
import {
  AffinePoint,
  GENERATOR,
  GRUMPKIN_ORDER,
  fixedBase,
  hashToGrumpkinScalar,
  pointFromX,
} from "../note/grumpkin.js";
import { cekFor } from "../note/cipher.js";
import { grumpkinCiphersuite as cs } from "../frost/ciphersuites/grumpkin.js";
import {
  evalInExponent,
  gjkrDeal,
  gjkrReveal,
  randomGrumpkinScalar,
} from "../frost/gjkrGrumpkin.js";
import { ORDER_TWO, offSubgroup } from "./helpers/torsion.js";
import {
  COMPLIANCE_CEREMONY_KIND,
  CeremonyError,
  CeremonyParams,
  CeremonyParticipant,
  CeremonyTranscript,
  DLEQ_TAG,
  DealerRecord,
  DealingBroadcast,
  FeldmanBroadcast,
  Partial,
  PrivateDealing,
  ThresholdError,
  assertShareMatches,
  buildTranscript,
  ceremonyContext,
  combine,
  lagrangeAtZero,
  parseShare,
  parseTranscript,
  partialDecrypt,
  proveDleq,
  serializeShare,
  serializeTranscript,
  thresholdCek,
  transcriptDigest,
  verifyDleq,
  verifyTranscript,
} from "../threshold/index.js";
import { runLocalComplianceCeremony } from "../unsafe-sim/index.js";
import type { LocalCeremonyResult } from "../unsafe-sim/index.js";

const PARAMS: CeremonyParams = {
  chainId: 31337n,
  threshold: 3,
  committeeSize: 5,
  nonce: `0x${"ab".repeat(32)}`,
};

const modQ = (k: bigint): bigint =>
  ((k % GRUMPKIN_ORDER) + GRUMPKIN_ORDER) % GRUMPKIN_ORDER;

function interpolate(shares: Map<bigint, bigint>, quorum: bigint[]): bigint {
  let c = 0n;
  for (const id of quorum)
    c = modQ(c + lagrangeAtZero(id, quorum) * (shares.get(id) ?? 0n));
  return c;
}

async function reasonOf(body: () => unknown): Promise<string> {
  try {
    await body();
  } catch (e) {
    if (e instanceof CeremonyError) return e.reason;
    throw e;
  }
  return "NO_ERROR";
}

async function messageOf(body: () => unknown): Promise<string> {
  try {
    await body();
  } catch (e) {
    if (e instanceof CeremonyError || e instanceof ThresholdError)
      return e.message;
    throw e;
  }
  return "NO_ERROR";
}

/** A note's ephemeral key as the chain shows it: x only, y recovered even. */
async function noteEphemeral(): Promise<{
  eph: bigint;
  ephX: bigint;
  P: AffinePoint;
}> {
  const eph = randomGrumpkinScalar();
  const ephX = (await fixedBase(eph)).x;
  return { eph, ephX, P: await pointFromX(ephX) };
}

async function partialsFor(
  quorum: bigint[],
  shares: Map<bigint, bigint>,
  P: AffinePoint,
): Promise<Partial[]> {
  return Promise.all(
    quorum.map((id) => partialDecrypt(id, shares.get(id) ?? 0n, P)),
  );
}

describe("compliance key ceremony on Grumpkin (GJKR, local participants)", () => {
  let run: LocalCeremonyResult;
  let shares: Map<bigint, bigint>;

  beforeAll(async () => {
    run = await runLocalComplianceCeremony(PARAMS);
    shares = new Map(run.shares.map((s) => [s.id, s.share]));
  });

  it("pins the proof-of-possession context for fixed parameters", () => {
    expect(ceremonyContext(PARAMS)).toBe(
      0x9bca61751781f31276026c74cd8d6887e3ca04e087e545e955fd14a9e046353n,
    );
  });

  it("publishes a transcript that verifies and whose key no single share opens", async () => {
    const verified = await verifyTranscript(parseTranscript(run.serialized), {
      chainId: PARAMS.chainId,
    });
    expect(cs.eq(verified.complianceKey, run.transcript.complianceKey)).toBe(
      true,
    );
    for (const share of run.shares) {
      assertShareMatches(share, verified, run.digest);
      expect(
        cs.eq(cs.scalarMul(share.share, GENERATOR), verified.complianceKey),
      ).toBe(false);
    }
    const c = interpolate(shares, [1n, 3n, 5n]);
    expect(cs.eq(cs.scalarMul(c, GENERATOR), verified.complianceKey)).toBe(
      true,
    );
    const below = interpolate(shares, [1n, 3n]);
    expect(cs.eq(cs.scalarMul(below, GENERATOR), verified.complianceKey)).toBe(
      false,
    );
  });

  it("recovers a note's CEK from any t DLEQ-checked partials, equal to the encryptor's (eph * C).x", async () => {
    const verified = await verifyTranscript(run.transcript);
    const { eph, ephX, P } = await noteEphemeral();
    const encryptorCek = await cekFor(eph, verified.complianceKey);
    for (const quorum of [
      [1n, 2n, 3n],
      [2n, 4n, 5n],
      [1n, 4n, 5n],
    ]) {
      const partials = await partialsFor(quorum, shares, P);
      expect(
        await thresholdCek(
          ephX,
          partials,
          verified.verificationKeys,
          verified.threshold,
        ),
      ).toBe(encryptorCek);
    }
  });

  it("never lets fewer than t, a repeated member, a forged point or a relabelled answer fill the quorum", async () => {
    const verified = await verifyTranscript(run.transcript);
    const { P } = await noteEphemeral();
    const partials = await partialsFor([2n, 4n, 5n], shares, P);
    const V = verified.verificationKeys;
    expect(
      await messageOf(() => combine(P, partials.slice(0, 2), V, 3)),
    ).toContain("2 valid partials, need 3");
    expect(
      await messageOf(() =>
        combine(P, [partials[0], partials[0], partials[0]], V, 3),
      ),
    ).toContain("1 valid partials, need 3");
    const forgedPoint: Partial = {
      ...partials[2],
      proof: { ...partials[2].proof, D: cs.scalarMul(5n, P) },
    };
    expect(
      await messageOf(() =>
        combine(P, [partials[0], partials[1], forgedPoint], V, 3),
      ),
    ).toContain("excluded: 5");
    const relabelled: Partial = { ...partials[2], id: 1n };
    expect(
      await messageOf(() =>
        combine(P, [partials[0], partials[1], relabelled], V, 3),
      ),
    ).toContain("excluded: 1");

    const robust = await combine(
      P,
      [forgedPoint, ...(await partialsFor([1n, 2n, 3n], shares, P))],
      V,
      3,
    );
    expect(robust.excluded).toEqual([5n]);
    expect(robust.used).toEqual([1n, 2n, 3n]);
    expect(
      cs.eq(robust.point, cs.scalarMul(interpolate(shares, [1n, 2n, 3n]), P)),
    ).toBe(true);
  });

  it("checks each DLEQ proof against its own verification key and point", async () => {
    const { P } = await noteEphemeral();
    const share = shares.get(3n) ?? 0n;
    const V = run.transcript.verificationKeys.get(3n) ?? GENERATOR;
    const proof = await proveDleq(share, P);
    expect(await verifyDleq(V, P, proof)).toBe(true);
    expect(
      await verifyDleq(run.transcript.verificationKeys.get(2n) ?? V, P, proof),
    ).toBe(false);
    expect(await verifyDleq(V, cs.scalarMul(2n, P), proof)).toBe(false);
    expect(await verifyDleq(V, P, { ...proof, z: modQ(proof.z + 1n) })).toBe(
      false,
    );
    expect(await verifyDleq(V, P, { ...proof, z: GRUMPKIN_ORDER })).toBe(false);
    await expect(proveDleq(share, { x: 0n, y: 0n })).rejects.toBeInstanceOf(
      ThresholdError,
    );
    await expect(proveDleq(share, { x: 1n, y: 2n })).rejects.toBeInstanceOf(
      ThresholdError,
    );
  });

  it("answers only for a point of the prime-order subgroup, and refuses a proof shifted by a small-order point", async () => {
    const { P } = await noteEphemeral();
    const share = shares.get(4n) ?? 0n;
    const V = run.transcript.verificationKeys.get(4n) ?? GENERATOR;
    for (const noKey of [ORDER_TWO, offSubgroup(P), { x: 1n, y: 0n }])
      await expect(proveDleq(share, noKey)).rejects.toThrow(
        /point to decrypt .* is not a key of the prime-order subgroup/,
      );
    expect(
      await messageOf(() => combine(offSubgroup(P), [], new Map(), 1)),
    ).toContain("is not a key of the prime-order subgroup");
    // D and B shifted by the point of order 2 satisfy both equations whenever the challenge is odd.
    const D = offSubgroup(cs.scalarMul(share, P));
    let forged: Partial["proof"] | null = null;
    while (forged === null) {
      const k = randomGrumpkinScalar();
      const A = cs.scalarMul(k, GENERATOR);
      const B = offSubgroup(cs.scalarMul(k, P));
      const e = await hashToGrumpkinScalar(DLEQ_TAG, [
        GENERATOR.x,
        GENERATOR.y,
        P.x,
        P.y,
        V.x,
        V.y,
        D.x,
        D.y,
        A.x,
        A.y,
        B.x,
        B.y,
      ]);
      if ((e & 1n) === 0n) continue;
      const z = modQ(k + e * share);
      expect(
        cs.eq(cs.scalarMul(z, GENERATOR), cs.add(A, cs.scalarMul(e, V))) &&
          cs.eq(cs.scalarMul(z, P), cs.add(B, cs.scalarMul(e, D))),
      ).toBe(true);
      forged = { D, A, B, z };
    }
    expect(await verifyDleq(V, P, forged)).toBe(false);
    expect(await verifyDleq(V, P, await proveDleq(share, P))).toBe(true);
  });

  it("refuses a transcript whose constant terms sum to the identity", async () => {
    const params: CeremonyParams = {
      ...PARAMS,
      threshold: 2,
      committeeSize: 2,
    };
    const context = ceremonyContext(params);
    const a0 = randomGrumpkinScalar();
    const secrets = [
      { dealer: 1n, a: [a0, randomGrumpkinScalar()] },
      { dealer: 2n, a: [GRUMPKIN_ORDER - a0, randomGrumpkinScalar()] },
    ];
    const dealers: DealerRecord[] = [];
    for (const secret of secrets) {
      const reveal = await gjkrReveal(secret, context);
      dealers.push({
        id: secret.dealer,
        pedersenCommitments: gjkrDeal(secret.dealer, [1n, 2n], 2).deal.pedersen,
        feldmanCommitments: reveal.feldman,
        pop: reveal.pop,
      });
    }
    const verificationKeys = new Map(
      [1n, 2n].map((j) => [
        j,
        cs.add(
          evalInExponent(dealers[0].feldmanCommitments, j),
          evalInExponent(dealers[1].feldmanCommitments, j),
        ),
      ]),
    );
    const transcript: CeremonyTranscript = {
      kind: COMPLIANCE_CEREMONY_KIND,
      ...params,
      context,
      dealers,
      complianceKey: { x: 1n, y: 0n },
      verificationKeys,
    };
    expect(
      cs.eq(
        cs.add(
          dealers[0].feldmanCommitments[0],
          dealers[1].feldmanCommitments[0],
        ),
        { x: 1n, y: 0n },
      ),
    ).toBe(true);
    expect(await messageOf(() => verifyTranscript(transcript))).toContain(
      "sum to the identity",
    );
  });

  it("refuses a wrong answer from a member that knows its own share", async () => {
    const { P } = await noteEphemeral();
    const share = shares.get(4n) ?? 0n;
    const V = run.transcript.verificationKeys.get(4n) ?? GENERATOR;
    const k = randomGrumpkinScalar();
    const A = cs.scalarMul(k, GENERATOR);
    const B = cs.scalarMul(k, P);
    const wrong = cs.scalarMul(share + 1n, P);
    const e = await hashToGrumpkinScalar(DLEQ_TAG, [
      GENERATOR.x,
      GENERATOR.y,
      P.x,
      P.y,
      V.x,
      V.y,
      wrong.x,
      wrong.y,
      A.x,
      A.y,
      B.x,
      B.y,
    ]);
    const forged = { D: wrong, A, B, z: modQ(k + e * share) };
    expect(
      cs.eq(cs.scalarMul(forged.z, GENERATOR), cs.add(A, cs.scalarMul(e, V))),
    ).toBe(true);
    expect(await verifyDleq(V, P, forged)).toBe(false);
  });

  it("round-trips the transcript and every share file byte for byte", () => {
    const reparsed = parseTranscript(run.serialized);
    expect(serializeTranscript(reparsed)).toBe(run.serialized);
    expect(transcriptDigest(serializeTranscript(reparsed))).toBe(run.digest);
    for (const share of run.shares) {
      const text = serializeShare(share);
      expect(serializeShare(parseShare(text))).toBe(text);
    }
  });

  it("rejects a transcript bound to another chain, nonce or key", async () => {
    expect(
      await reasonOf(() => verifyTranscript(run.transcript, { chainId: 1n })),
    ).toBe("TRANSCRIPT_MISMATCH");
    expect(
      await reasonOf(() =>
        verifyTranscript({
          ...run.transcript,
          nonce: `0x${"cd".repeat(32)}`,
        }),
      ),
    ).toBe("TRANSCRIPT_MISMATCH");
    expect(
      await reasonOf(() =>
        verifyTranscript({
          ...run.transcript,
          complianceKey: cs.scalarMul(randomGrumpkinScalar(), GENERATOR),
        }),
      ),
    ).toBe("TRANSCRIPT_MISMATCH");
  });

  it("rejects a substituted dealer commitment, an off-curve one, a dropped dealer and a moved verification key", async () => {
    const dealers = [...run.transcript.dealers];
    dealers[1] = {
      ...dealers[1],
      feldmanCommitments: [
        cs.scalarMul(randomGrumpkinScalar(), GENERATOR),
        ...dealers[1].feldmanCommitments.slice(1),
      ],
    };
    expect(
      await reasonOf(() => verifyTranscript({ ...run.transcript, dealers })),
    ).toBe("MALFORMED");
    const offCurve = [...run.transcript.dealers];
    offCurve[0] = {
      ...offCurve[0],
      pedersenCommitments: [
        { x: 0n, y: 0n },
        ...offCurve[0].pedersenCommitments.slice(1),
      ],
    };
    expect(
      await messageOf(() =>
        verifyTranscript({ ...run.transcript, dealers: offCurve }),
      ),
    ).toContain("is not a key of the prime-order subgroup");
    for (const noKey of [
      { x: 1n, y: 0n },
      offSubgroup(run.transcript.dealers[0].pedersenCommitments[0]),
    ]) {
      const dealersWith = [...run.transcript.dealers];
      dealersWith[0] = {
        ...dealersWith[0],
        pedersenCommitments: [
          noKey,
          ...dealersWith[0].pedersenCommitments.slice(1),
        ],
      };
      expect(
        await messageOf(() =>
          verifyTranscript({ ...run.transcript, dealers: dealersWith }),
        ),
      ).toContain("dealer 1 Pedersen commitment 0 is not a key");
    }
    expect(
      await reasonOf(() =>
        verifyTranscript({
          ...run.transcript,
          dealers: run.transcript.dealers.slice(1),
        }),
      ),
    ).toBe("MALFORMED");
    const keys = new Map(run.transcript.verificationKeys);
    keys.set(2n, keys.get(3n) ?? GENERATOR);
    expect(
      await reasonOf(() =>
        verifyTranscript({ ...run.transcript, verificationKeys: keys }),
      ),
    ).toBe("TRANSCRIPT_MISMATCH");
  });

  it("refuses a share file from another transcript or with a foreign scalar", async () => {
    const verified = await verifyTranscript(run.transcript);
    const share = run.shares[0];
    expect(
      await reasonOf(() =>
        assertShareMatches(share, verified, `0x${"00".repeat(32)}`),
      ),
    ).toBe("TRANSCRIPT_MISMATCH");
    expect(
      await reasonOf(() =>
        assertShareMatches(
          { ...share, share: modQ(share.share + 1n) },
          verified,
          run.digest,
        ),
      ),
    ).toBe("TRANSCRIPT_MISMATCH");
  });

  it("refuses a one-member threshold, a threshold above the committee and a short nonce", async () => {
    for (const bad of [
      { ...PARAMS, threshold: 1 },
      { ...PARAMS, threshold: 6 },
      { ...PARAMS, committeeSize: 65, threshold: 3 },
      { ...PARAMS, nonce: "0x1234" },
      { ...PARAMS, chainId: 0n },
    ]) {
      expect(await reasonOf(() => ceremonyContext(bad))).toBe("INVALID_PARAMS");
    }
  });

  it("rejects malformed transcript text with a typed error", async () => {
    expect(await reasonOf(() => parseTranscript("{"))).toBe("MALFORMED");
    const raw = JSON.parse(run.serialized) as { chainId: string };
    raw.chainId = "031337";
    expect(await reasonOf(() => parseTranscript(JSON.stringify(raw)))).toBe(
      "MALFORMED",
    );
  });
});

interface Manual {
  readonly participants: Map<bigint, CeremonyParticipant>;
  readonly broadcasts: DealingBroadcast[];
  readonly dealings: PrivateDealing[];
}

function dealAll(): Manual {
  const participants = new Map<bigint, CeremonyParticipant>();
  const broadcasts: DealingBroadcast[] = [];
  const dealings: PrivateDealing[] = [];
  for (let i = 1n; i <= BigInt(PARAMS.committeeSize); i++) {
    const dealt = CeremonyParticipant.deal(i, PARAMS);
    participants.set(i, dealt.participant);
    broadcasts.push(dealt.broadcast);
    dealings.push(...dealt.dealings);
  }
  return { participants, broadcasts, dealings };
}

function participant(m: Manual, id: bigint): CeremonyParticipant {
  const p = m.participants.get(id);
  if (p === undefined) throw new Error(`no participant ${id}`);
  return p;
}

function deliver(m: Manual, dealings: PrivateDealing[]) {
  const complaints = [];
  for (const d of dealings) {
    const broadcast = m.broadcasts.find((b) => b.dealer === d.dealer);
    if (broadcast === undefined) throw new Error(`no broadcast ${d.dealer}`);
    const complaint = participant(m, d.recipient).acceptDealing(broadcast, d);
    if (complaint !== null) complaints.push(complaint);
  }
  return complaints;
}

describe("compliance key ceremony complaints abort the run", () => {
  it("a bad Pedersen share draws a complaint naming the dealer, and nobody can reveal", async () => {
    const m = dealAll();
    const tampered = m.dealings.map((d) =>
      d.dealer === 2n && d.recipient === 4n
        ? { ...d, share: modQ(d.share + 1n) }
        : d,
    );
    expect(deliver(m, tampered)).toEqual([
      { accuser: 4n, accused: 2n, round: "pedersen" },
    ]);
    expect(await reasonOf(() => participant(m, 4n).revealFeldman())).toBe(
      "COMPLAINT",
    );
    const guidance = await messageOf(() => participant(m, 4n).revealFeldman());
    expect(guidance).toContain("equally suspect");
    expect(guidance).toContain("same threshold and roster");
  });

  it("Feldman commitments that disagree with the dealt polynomial, or a forged proof of possession, draw a complaint", async () => {
    const m = dealAll();
    expect(deliver(m, m.dealings)).toEqual([]);
    const reveals: FeldmanBroadcast[] = [];
    for (const p of m.participants.values())
      reveals.push(await p.revealFeldman());
    const moved: FeldmanBroadcast = {
      ...reveals[2],
      feldmanCommitments: [
        reveals[2].feldmanCommitments[0],
        cs.scalarMul(randomGrumpkinScalar(), GENERATOR),
        reveals[2].feldmanCommitments[2],
      ],
    };
    expect(await participant(m, 1n).acceptFeldman(moved)).toEqual({
      accuser: 1n,
      accused: 3n,
      round: "feldman",
    });
    const forgedPoP: FeldmanBroadcast = {
      ...reveals[1],
      pop: { ...reveals[1].pop, z: modQ(reveals[1].pop.z + 1n) },
    };
    expect(await participant(m, 4n).acceptFeldman(forgedPoP)).toEqual({
      accuser: 4n,
      accused: 2n,
      round: "feldman",
    });
  });

  it("a participant refuses to attest a transcript other than the one it saw", async () => {
    const m = dealAll();
    deliver(m, m.dealings);
    const reveals: FeldmanBroadcast[] = [];
    for (const p of m.participants.values())
      reveals.push(await p.revealFeldman());
    for (const p of m.participants.values())
      for (const r of reveals) expect(await p.acceptFeldman(r)).toBe(null);
    const honest = buildTranscript(PARAMS, m.broadcasts, reveals);
    const swapped = [...m.broadcasts];
    swapped[0] = {
      ...swapped[0],
      pedersenCommitments: [
        GENERATOR,
        ...swapped[0].pedersenCommitments.slice(1),
      ],
    };
    const forged = buildTranscript(PARAMS, swapped, reveals);
    expect(
      await reasonOf(() =>
        participant(m, 2n).finish(
          forged,
          transcriptDigest(serializeTranscript(forged)),
        ),
      ),
    ).toBe("TRANSCRIPT_MISMATCH");
    const movedKey: CeremonyTranscript = {
      ...honest,
      verificationKeys: new Map(honest.verificationKeys).set(
        2n,
        honest.verificationKeys.get(3n) ?? GENERATOR,
      ),
    };
    expect(
      await reasonOf(() =>
        participant(m, 2n).finish(
          movedKey,
          transcriptDigest(serializeTranscript(movedKey)),
        ),
      ),
    ).toBe("TRANSCRIPT_MISMATCH");
    const share = participant(m, 2n).finish(
      honest,
      transcriptDigest(serializeTranscript(honest)),
    );
    expect(
      cs.eq(
        share.verificationKey,
        honest.verificationKeys.get(2n) ?? GENERATOR,
      ),
    ).toBe(true);
  });
});
