// SIMULATED: every participant of the compliance ceremony runs in this one process, so this process sees every
// share. Test chains and tests only; a launch ceremony runs each CeremonyParticipant on its member's own machine.

import {
  CeremonyError,
  CeremonyParams,
  CeremonyParticipant,
  CeremonyTranscript,
  Complaint,
  DealingBroadcast,
  FeldmanBroadcast,
  ParticipantShare,
  PrivateDealing,
  buildTranscript,
  ceremonyParticipants,
  serializeTranscript,
  transcriptDigest,
} from "../threshold/ceremony.js";

export interface LocalCeremonyResult {
  readonly transcript: CeremonyTranscript;
  readonly serialized: string;
  readonly digest: string;
  readonly shares: readonly ParticipantShare[];
}

export async function runLocalComplianceCeremony(
  params: CeremonyParams,
): Promise<LocalCeremonyResult> {
  const ids = ceremonyParticipants(params.committeeSize);
  const participants = new Map<bigint, CeremonyParticipant>();
  const broadcasts: DealingBroadcast[] = [];
  const outbox: PrivateDealing[] = [];
  for (const id of ids) {
    const dealt = await CeremonyParticipant.deal(id, params);
    participants.set(id, dealt.participant);
    broadcasts.push(dealt.broadcast);
    outbox.push(...dealt.dealings);
  }
  const complaints: Complaint[] = [];
  for (const dealing of outbox) {
    const recipient = participants.get(dealing.recipient);
    const broadcast = broadcasts.find((b) => b.dealer === dealing.dealer);
    if (recipient === undefined || broadcast === undefined)
      throw new CeremonyError(
        "MALFORMED",
        `dealing from ${dealing.dealer} to ${dealing.recipient} has no participant or broadcast`,
      );
    const complaint = await recipient.acceptDealing(broadcast, dealing);
    if (complaint !== null) complaints.push(complaint);
  }
  if (complaints.length > 0)
    throw new CeremonyError(
      "COMPLAINT",
      `dealing round complaints by ${[...new Set(complaints.map((c) => c.accuser))].join(", ")} against ${[...new Set(complaints.map((c) => c.accused))].join(", ")}; the accuser and the accused are equally suspect: re-run with the same threshold and roster`,
    );
  const reveals: FeldmanBroadcast[] = [];
  for (const id of ids) {
    const participant = participants.get(id);
    if (participant === undefined)
      throw new CeremonyError("MALFORMED", `participant ${id} is missing`);
    reveals.push(await participant.revealFeldman());
  }
  for (const participant of participants.values()) {
    for (const reveal of reveals) {
      const complaint = await participant.acceptFeldman(reveal);
      if (complaint !== null)
        throw new CeremonyError(
          "COMPLAINT",
          `participant ${complaint.accuser} complained against dealer ${complaint.accused} in the Feldman round; the accuser and the accused are equally suspect: re-run with the same threshold and roster`,
        );
    }
  }
  const transcript = buildTranscript(params, broadcasts, reveals);
  const serialized = serializeTranscript(transcript);
  const digest = transcriptDigest(serialized);
  const shares = ids.map((id) => {
    const participant = participants.get(id);
    if (participant === undefined)
      throw new CeremonyError("MALFORMED", `participant ${id} is missing`);
    return participant.finish(transcript, digest);
  });
  return { transcript, serialized, digest, shares };
}
