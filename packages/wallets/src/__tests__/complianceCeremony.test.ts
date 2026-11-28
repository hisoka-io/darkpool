import { describe, it, expect, beforeAll } from "vitest";
import { Fr } from "@aztec/foundation/fields";
import {
  BASE8,
  scalarBaseMul,
  pointEq,
  randScalar,
  interpolateAtZero,
  modSub,
  type Point,
} from "../tss/index.js";
import {
  CeremonyError,
  CeremonyParams,
  CeremonyParticipant,
  CeremonyTranscript,
  DealingBroadcast,
  FeldmanBroadcast,
  PrivateDealing,
  assertShareMatches,
  buildTranscript,
  ceremonyContext,
  combine,
  parseShare,
  parseTranscript,
  partialDecrypt,
  serializeShare,
  serializeTranscript,
  thresholdCek,
  transcriptDigest,
  verifyTranscript,
} from "../threshold/index.js";
import { runLocalComplianceCeremony } from "../unsafe-sim/index.js";
import type { LocalCeremonyResult } from "../unsafe-sim/index.js";
import { deriveCek } from "../crypto/kem.js";

const PARAMS: CeremonyParams = {
  chainId: 31337n,
  threshold: 3,
  committeeSize: 5,
  nonce: `0x${"ab".repeat(32)}`,
};

async function reasonOf(body: () => Promise<unknown>): Promise<string> {
  try {
    await body();
  } catch (e) {
    if (e instanceof CeremonyError) return e.reason;
    throw e;
  }
  return "NO_ERROR";
}

function syncReasonOf(body: () => unknown): string {
  try {
    body();
  } catch (e) {
    if (e instanceof CeremonyError) return e.reason;
    throw e;
  }
  return "NO_ERROR";
}

async function messageOf(body: () => Promise<unknown>): Promise<string> {
  try {
    await body();
  } catch (e) {
    if (e instanceof CeremonyError) return e.message;
    throw e;
  }
  return "NO_ERROR";
}

async function noteEphemeral(): Promise<{ eph: bigint; ephPub: Point }> {
  const eph = randScalar();
  return { eph, ephPub: scalarBaseMul(eph) };
}

describe("compliance key ceremony (GJKR, local participants)", () => {
  let run: LocalCeremonyResult;

  beforeAll(async () => {
    run = await runLocalComplianceCeremony(PARAMS);
  });

  it("pins the proof-of-possession context for fixed parameters", () => {
    expect(ceremonyContext(PARAMS)).toBe(
      0xa902ca1c7fbc7e54e69973ed3d93aa6df2d67226a0ed82729b818b9618c39b2n,
    );
  });

  it("publishes a transcript that verifies and whose key no single share opens", async () => {
    const verified = await verifyTranscript(parseTranscript(run.serialized), {
      chainId: PARAMS.chainId,
    });
    expect(pointEq(verified.complianceKey, run.transcript.complianceKey)).toBe(
      true,
    );
    expect(verified.threshold).toBe(3);
    expect(verified.committeeSize).toBe(5);
    for (const share of run.shares) {
      assertShareMatches(share, verified, run.digest);
      expect(pointEq(scalarBaseMul(share.share), verified.complianceKey)).toBe(
        false,
      );
    }
    const quorum = [1n, 3n, 5n];
    const c = interpolateAtZero(
      new Map(run.shares.map((s) => [s.id, s.share])),
      quorum,
    );
    expect(pointEq(scalarBaseMul(c), verified.complianceKey)).toBe(true);
    const belowThreshold = interpolateAtZero(
      new Map(run.shares.map((s) => [s.id, s.share])),
      [1n, 3n],
    );
    expect(pointEq(scalarBaseMul(belowThreshold), verified.complianceKey)).toBe(
      false,
    );
  });

  it("a threshold of Chaum-Pedersen-checked partials recovers a note's CEK; fewer cannot", async () => {
    const verified = await verifyTranscript(run.transcript);
    const { eph, ephPub } = await noteEphemeral();
    const expected = deriveCek(new Fr(eph), verified.complianceKey);
    const byId = new Map(run.shares.map((s) => [s.id, s]));
    const partials = await Promise.all(
      [2n, 4n, 5n].map((id) => partialDecrypt(id, byId.get(id)!.share, ephPub)),
    );
    const cek = await thresholdCek(
      ephPub,
      partials,
      verified.verificationKeys,
      verified.threshold,
    );
    expect(cek.equals(expected)).toBe(true);
    await expect(
      combine(
        ephPub,
        partials.slice(0, 2),
        verified.verificationKeys,
        verified.threshold,
      ),
    ).rejects.toThrow("2 valid partials, need >= 3");
    const forged = { ...partials[2], id: 1n };
    await expect(
      combine(
        ephPub,
        [partials[0], partials[1], forged],
        verified.verificationKeys,
        verified.threshold,
      ),
    ).rejects.toThrow("2 valid partials, need >= 3");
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
    const otherNonce: CeremonyTranscript = {
      ...run.transcript,
      nonce: `0x${"cd".repeat(32)}`,
    };
    expect(await reasonOf(() => verifyTranscript(otherNonce))).toBe(
      "TRANSCRIPT_MISMATCH",
    );
    const otherKey: CeremonyTranscript = {
      ...run.transcript,
      complianceKey: scalarBaseMul(randScalar()),
    };
    expect(await reasonOf(() => verifyTranscript(otherKey))).toBe(
      "TRANSCRIPT_MISMATCH",
    );
  });

  it("rejects a substituted dealer commitment, a dropped dealer and a moved verification key", async () => {
    const dealers = [...run.transcript.dealers];
    dealers[1] = {
      ...dealers[1],
      feldmanCommitments: [
        scalarBaseMul(randScalar()),
        ...dealers[1].feldmanCommitments.slice(1),
      ],
    };
    expect(
      await reasonOf(() => verifyTranscript({ ...run.transcript, dealers })),
    ).toBe("MALFORMED");
    expect(
      await reasonOf(() =>
        verifyTranscript({
          ...run.transcript,
          dealers: run.transcript.dealers.slice(1),
        }),
      ),
    ).toBe("MALFORMED");
    const keys = new Map(run.transcript.verificationKeys);
    keys.set(2n, keys.get(3n)!);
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
      syncReasonOf(() =>
        assertShareMatches(share, verified, `0x${"00".repeat(32)}`),
      ),
    ).toBe("TRANSCRIPT_MISMATCH");
    expect(
      syncReasonOf(() =>
        assertShareMatches(
          { ...share, share: modSub(share.share + 1n) },
          verified,
          run.digest,
        ),
      ),
    ).toBe("TRANSCRIPT_MISMATCH");
  });

  it("refuses a one-member threshold, a threshold above the committee and a short nonce", () => {
    for (const bad of [
      { ...PARAMS, threshold: 1 },
      { ...PARAMS, threshold: 6 },
      { ...PARAMS, committeeSize: 65, threshold: 3 },
      { ...PARAMS, nonce: "0x1234" },
      { ...PARAMS, chainId: 0n },
    ]) {
      expect(syncReasonOf(() => ceremonyContext(bad))).toBe("INVALID_PARAMS");
    }
  });

  it("rejects malformed transcript text with a typed error", () => {
    expect(syncReasonOf(() => parseTranscript("{"))).toBe("MALFORMED");
    const raw = JSON.parse(run.serialized) as { chainId: string };
    raw.chainId = "031337";
    expect(syncReasonOf(() => parseTranscript(JSON.stringify(raw)))).toBe(
      "MALFORMED",
    );
  });
});

interface Manual {
  readonly participants: Map<bigint, CeremonyParticipant>;
  readonly broadcasts: DealingBroadcast[];
  readonly dealings: PrivateDealing[];
}

async function dealAll(): Promise<Manual> {
  const participants = new Map<bigint, CeremonyParticipant>();
  const broadcasts: DealingBroadcast[] = [];
  const dealings: PrivateDealing[] = [];
  for (let i = 1n; i <= BigInt(PARAMS.committeeSize); i++) {
    const dealt = await CeremonyParticipant.deal(i, PARAMS);
    participants.set(i, dealt.participant);
    broadcasts.push(dealt.broadcast);
    dealings.push(...dealt.dealings);
  }
  return { participants, broadcasts, dealings };
}

async function deliver(m: Manual, dealings: PrivateDealing[]) {
  const complaints = [];
  for (const d of dealings) {
    const complaint = await m.participants
      .get(d.recipient)!
      .acceptDealing(m.broadcasts.find((b) => b.dealer === d.dealer)!, d);
    if (complaint !== null) complaints.push(complaint);
  }
  return complaints;
}

describe("compliance key ceremony complaints abort the run", () => {
  it("a bad Pedersen share draws a complaint naming the dealer, and nobody can reveal", async () => {
    const m = await dealAll();
    const tampered = m.dealings.map((d) =>
      d.dealer === 2n && d.recipient === 4n
        ? { ...d, share: modSub(d.share + 1n) }
        : d,
    );
    const complaints = await deliver(m, tampered);
    expect(complaints).toEqual([
      { accuser: 4n, accused: 2n, round: "pedersen" },
    ]);
    expect(await reasonOf(() => m.participants.get(4n)!.revealFeldman())).toBe(
      "COMPLAINT",
    );
    const guidance = await messageOf(() =>
      m.participants.get(4n)!.revealFeldman(),
    );
    expect(guidance).toContain("equally suspect");
    expect(guidance).toContain("same threshold and roster");
    expect(guidance).not.toContain("without");
  });

  it("Feldman commitments that disagree with the dealt polynomial draw a complaint", async () => {
    const m = await dealAll();
    expect(await deliver(m, m.dealings)).toEqual([]);
    const reveals: FeldmanBroadcast[] = [];
    for (const p of m.participants.values())
      reveals.push(await p.revealFeldman());
    reveals[2] = {
      ...reveals[2],
      feldmanCommitments: [
        reveals[2].feldmanCommitments[0],
        scalarBaseMul(randScalar()),
        reveals[2].feldmanCommitments[2],
      ],
    };
    const complaint = await m.participants.get(1n)!.acceptFeldman(reveals[2]);
    expect(complaint).toEqual({ accuser: 1n, accused: 3n, round: "feldman" });
    const forgedPoP: FeldmanBroadcast = {
      ...reveals[1],
      pop: { ...reveals[1].pop, z: modSub(reveals[1].pop.z + 1n) },
    };
    expect(await m.participants.get(4n)!.acceptFeldman(forgedPoP)).toEqual({
      accuser: 4n,
      accused: 2n,
      round: "feldman",
    });
  });

  it("a participant refuses to attest a transcript other than the one it saw", async () => {
    const m = await dealAll();
    await deliver(m, m.dealings);
    const reveals: FeldmanBroadcast[] = [];
    for (const p of m.participants.values())
      reveals.push(await p.revealFeldman());
    for (const p of m.participants.values())
      for (const r of reveals) expect(await p.acceptFeldman(r)).toBe(null);
    const honest = buildTranscript(PARAMS, m.broadcasts, reveals);
    const swapped = [...m.broadcasts];
    swapped[0] = {
      ...swapped[0],
      pedersenCommitments: [BASE8, ...swapped[0].pedersenCommitments.slice(1)],
    };
    const forged = buildTranscript(PARAMS, swapped, reveals);
    const digest = transcriptDigest(serializeTranscript(forged));
    expect(
      syncReasonOf(() => m.participants.get(2n)!.finish(forged, digest)),
    ).toBe("TRANSCRIPT_MISMATCH");
    const movedKey: CeremonyTranscript = {
      ...honest,
      verificationKeys: new Map(honest.verificationKeys).set(
        2n,
        honest.verificationKeys.get(3n)!,
      ),
    };
    expect(
      syncReasonOf(() =>
        m.participants
          .get(2n)!
          .finish(movedKey, transcriptDigest(serializeTranscript(movedKey))),
      ),
    ).toBe("TRANSCRIPT_MISMATCH");
    const share = m.participants
      .get(2n)!
      .finish(honest, transcriptDigest(serializeTranscript(honest)));
    expect(
      pointEq(share.verificationKey, honest.verificationKeys.get(2n)!),
    ).toBe(true);
  });
});
