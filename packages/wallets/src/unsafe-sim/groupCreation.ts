// SIMULATED: every member of the group's DKG and signing round runs in this one process, so this process sees every
// share. Test chains and tests only; a real creation runs each member's GJKR and FROST steps on its own device.

import {
  type Commitment,
  type FeldmanReveal,
  type GroupAckRecord,
  type GjkrKeyShare,
  type GroupDeployment,
  type GroupPost,
  type NonceHandle,
  type UnsignedGroupPost,
  acknowledgeGroupPost,
  bindingFactors,
  commit,
  coordinatorAggregate,
  createGroupPost,
  gjkrAssertAgreement,
  gjkrDeal,
  gjkrFinalize,
  gjkrQualify,
  gjkrReveal,
  gjkrTranscriptDigest,
  groupCommitment,
  InMemoryGroupAckRecord,
  grumpkinCiphersuite as cs,
  messageAfterCopyCheck,
  signShare,
} from "../frost/index.js";
import {
  type GroupSpendKey,
  groupSpendSignature,
  groupSpendSigningMessage,
} from "../frost/groupSpend.js";
import type { GroupDoorKey } from "../keys/groupDoor.js";
import type { GroupCopyKey } from "../keys/seed.js";
import type { AffinePoint, SchnorrSignature } from "../note/grumpkin.js";

export interface LocalGroupDkg {
  readonly keys: readonly GjkrKeyShare[];
  readonly digest: bigint;
  /** The t and n the run used: what each member expects of the post. */
  readonly threshold: number;
  readonly members: number;
}

function fresh32(): Uint8Array {
  return globalThis.crypto.getRandomValues(new Uint8Array(32));
}

/** An honest GJKR run over one shared broadcast; each member's digest is checked against the others'. */
export async function runLocalGroupDkg(
  participants: bigint[],
  t: number,
  context: bigint,
): Promise<LocalGroupDkg> {
  const runs = participants.map((id) => gjkrDeal(id, participants, t));
  const deals = runs.map((r) => r.deal);
  const qual = gjkrQualify(deals, t, new Map(), new Map());
  const reveals: FeldmanReveal[] = [];
  for (const r of runs) reveals.push(await gjkrReveal(r.secret, context));
  const keys: GjkrKeyShare[] = [];
  for (const j of participants) {
    const received = new Map<bigint, bigint>();
    for (const d of deals) {
      const send = d.shares.get(j);
      if (send === undefined)
        throw new Error(`dealer ${d.dealer} sent no share to ${j}`);
      received.set(d.dealer, send.s);
    }
    keys.push(
      await gjkrFinalize(j, participants, t, qual, received, reveals, context),
    );
  }
  const digest = await gjkrTranscriptDigest({
    participants,
    t,
    context,
    pedersen: new Map(deals.map((d) => [d.dealer, d.pedersen])),
    complaints: new Map(),
    answers: new Map(),
    qual,
    reveals,
  });
  const reported = new Map(participants.map((j) => [j, digest]));
  for (const j of participants)
    gjkrAssertAgreement(j, digest, participants, reported);
  return { keys, digest, threshold: t, members: participants.length };
}

/** FROST signing by `signers`; each signer takes its message from `messageFor`, so each can refuse on its own. The
 *  challenge is over `signingKey`: the group key, or a group address's `AK_d` whose tweak the caller adds after. */
export async function localFrostSign(
  keys: readonly GjkrKeyShare[],
  signers: bigint[],
  threshold: number,
  messageFor: (id: bigint) => Promise<Uint8Array>,
  signingKey: AffinePoint = keys[0].groupKey,
): Promise<{ R: AffinePoint; z: bigint }> {
  const gpk = signingKey;
  const own = new Map<bigint, Uint8Array>();
  for (const id of signers) own.set(id, await messageFor(id));
  const msg = own.get(signers[0]);
  if (msg === undefined) throw new Error("no signers");
  const rounds = new Map<
    bigint,
    { nonces: NonceHandle; commitment: Commitment<AffinePoint> }
  >();
  for (const id of signers) {
    const key = keys.find((k) => k.id === id);
    if (key === undefined) throw new Error(`signer ${id} holds no key share`);
    rounds.set(id, await commit(cs, id, key.share, fresh32(), fresh32()));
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
    const m = own.get(id);
    const publicShare = keys[0].verifyingShares.get(id);
    if (!key || !round || !m || !publicShare)
      throw new Error(`signer ${id} lost its round state`);
    partials.push({
      id,
      z: await signShare(cs, id, round.nonces, key.share, gpk, m, commitments),
      publicShare,
    });
  }
  return coordinatorAggregate(
    cs,
    R,
    gpk,
    msg,
    commitments,
    partials,
    threshold,
  );
}

/** A spend of a note at a group address signed by `signers` in one process; null when a fresh round is needed. */
export async function localGroupSpendSign(
  keys: readonly GjkrKeyShare[],
  signers: bigint[],
  threshold: number,
  key: GroupSpendKey,
  m: bigint,
): Promise<SchnorrSignature | null> {
  const msg = groupSpendSigningMessage(m);
  const aggregate = await localFrostSign(
    keys,
    signers,
    threshold,
    async () => msg,
    key.authority,
  );
  return groupSpendSignature(key, m, aggregate);
}

export interface LocalGroupCreation extends LocalGroupDkg {
  readonly post: GroupPost;
  readonly secret: bigint;
}

/** Every member acks its copy under its own ack record (`acks`, in member order), then `signers` sign, each checking
 *  its copy, its own door key and every member's ack first. */
export async function localSignGroupPost(params: {
  dkg: LocalGroupDkg;
  copyKeys: readonly GroupCopyKey[];
  doorKeys: readonly GroupDoorKey[];
  acks: readonly GroupAckRecord[];
  post: UnsignedGroupPost;
  threshold: number;
  signers: bigint[];
  at: GroupDeployment;
}): Promise<GroupPost> {
  if (params.acks.length !== params.copyKeys.length)
    throw new Error(
      `${params.acks.length} ack records for ${params.copyKeys.length} members; pass one per member`,
    );
  if (params.doorKeys.length !== params.copyKeys.length)
    throw new Error(
      `${params.doorKeys.length} door keys for ${params.copyKeys.length} members; pass one per member`,
    );
  const gpk = params.dkg.keys[0].groupKey;
  const expectFor = (member: number) => ({
    gpk,
    transcriptDigest: params.dkg.digest,
    threshold: params.dkg.threshold,
    members: params.dkg.members,
    copyKeySecret: params.copyKeys[member].secret,
    pool: params.doorKeys[member].pool,
    doorKey: params.doorKeys[member].doorKey,
  });
  const acks = [];
  for (let i = 0; i < params.copyKeys.length; i++)
    acks.push(
      await acknowledgeGroupPost(
        params.post,
        params.at,
        expectFor(i),
        params.acks[i],
      ),
    );
  const acknowledged = { ...params.post, acks };
  const memberCopyKeys = params.copyKeys.map((k) => k.publicKey);
  const memberDoorKeys = params.doorKeys.map((k) => k.doorKey);
  const signature = await localFrostSign(
    params.dkg.keys,
    params.signers,
    params.threshold,
    (id) =>
      messageAfterCopyCheck(acknowledged, params.at, {
        ...expectFor(Number(id) - 1),
        memberCopyKeys,
        memberDoorKeys,
      }),
  );
  return { ...acknowledged, signature };
}

/** DKG, the creator's post (member 1 creates) for the pool every door key names, every member's ack and the
 *  quorum's signature. Each member acks under `acks` when given (one record per member), else under a record of its
 *  own that starts empty. */
export async function runLocalGroupCreation(params: {
  copyKeys: readonly GroupCopyKey[];
  doorKeys: readonly GroupDoorKey[];
  threshold: number;
  signers: bigint[];
  at: GroupDeployment;
  context: bigint;
  acks?: readonly GroupAckRecord[];
}): Promise<LocalGroupCreation> {
  const pool = params.doorKeys[0]?.pool;
  if (pool === undefined)
    throw new Error(
      "a local group creation needs one door key per member, and none was passed",
    );
  const participants = params.copyKeys.map((_, i) => BigInt(i + 1));
  const dkg = await runLocalGroupDkg(
    participants,
    params.threshold,
    params.context,
  );
  const created = await createGroupPost({
    gpk: dkg.keys[0].groupKey,
    threshold: params.threshold,
    transcriptDigest: dkg.digest,
    memberCopyKeys: params.copyKeys.map((k) => k.publicKey),
    pool,
    memberDoorKeys: params.doorKeys.map((k) => k.doorKey),
  });
  const post = await localSignGroupPost({
    dkg,
    copyKeys: params.copyKeys,
    doorKeys: params.doorKeys,
    acks:
      params.acks ?? params.copyKeys.map(() => new InMemoryGroupAckRecord()),
    post: created.post,
    threshold: params.threshold,
    signers: params.signers,
    at: params.at,
  });
  return { ...dkg, post, secret: created.secret };
}
