// Group creation: the group's random secret, one copy of it per member and a FROST-signed binding of the secret to
// the group's points. A member uses its copy only after checking it against the binding, so a creator that hands one
// member a different secret is refused by that member instead of leaving it unable to prove the group's spends.

import { getAddress } from "ethers";
import {
  type FullViewingKey,
  deriveGroupViewing,
  newGroupSecret,
} from "../keys/account.js";
import {
  assertGroupDoor,
  type GroupDoor,
  GroupDoorError,
  MAX_GROUP_MEMBERS,
} from "../keys/groupDoor.js";
import { kdf, KEY_LABELS } from "../keys/labels.js";
import {
  type AffinePoint,
  FR_MODULUS,
  GRUMPKIN_ORDER,
  ecdhX,
  type SchnorrSignature,
  fixedBase,
  isOnCurve,
  pointFromX,
  schnorrSignHedged,
  schnorrVerify,
} from "../note/grumpkin.js";
import {
  encodeMessage,
  grumpkinCiphersuite as cs,
} from "./ciphersuites/grumpkin.js";
import { type Signature, verify } from "./frost.js";
import { randomGrumpkinScalar } from "./gjkrGrumpkin.js";

/** The most members one creation posts; it bounds the restore's trial work per post and the post's calldata. */
export { MAX_GROUP_MEMBERS };

export type GroupRefusal =
  | "ALREADY_ACKNOWLEDGED"
  | "MALFORMED"
  | "BAD_SIGNATURE"
  | "DOOR_MISMATCH"
  | "NOT_A_MEMBER"
  | "QUORUM_MISMATCH"
  | "SECRET_MISMATCH"
  | "UNACKNOWLEDGED"
  | "VIEW_MISMATCH"
  | "WRONG_GROUP_KEY";

export class GroupError extends Error {
  constructor(
    readonly reason: GroupRefusal,
    message: string,
  ) {
    super(`group: ${message}`);
    this.name = "GroupError";
  }
}

/** One member's on-chain copy: the x of a fresh ephemeral point and the secret under a pad only its copy key opens.
 *  No tag: a member finds its copy by trial, so copies of one member in two groups share nothing. */
export interface GroupCopy {
  readonly ephX: bigint;
  readonly sealed: bigint;
}

/** Where a creation is posted: a binding names the chain and the board, so a post replayed elsewhere fails. */
export interface GroupDeployment {
  readonly chainId: bigint;
  readonly board: bigint;
}

/** What a creation posts, before the quorum signs it. */
export interface UnsignedGroupPost {
  readonly gpk: AffinePoint;
  readonly threshold: number;
  readonly transcriptDigest: bigint;
  /** `H_GROUP_SECRET([s_g, gpk.x, gpk.y])` */
  readonly secretCommit: bigint;
  readonly NK: AffinePoint;
  readonly V: AffinePoint;
  readonly copies: readonly GroupCopy[];
  /** The pool the group's addresses belong to: its door, and so its owners, are per pool. */
  readonly pool: string;
  /** Member i's hash-only door key (`GroupDoorKey.doorKey`), in copy order. */
  readonly doorKeys: readonly bigint[];
}

/** A post every member acknowledged: `acks[i]` is member i's Schnorr signature under its copy key over
 *  `groupAckMessage(binding, i)`, given only after its own copy checked out. Only the holder of a copy key can
 *  produce its ack, so a post nobody acknowledged under a member's key is not that member's group. */
export interface AcknowledgedGroupPost extends UnsignedGroupPost {
  readonly acks: readonly SchnorrSignature[];
}

export interface GroupPost extends AcknowledgedGroupPost {
  readonly signature: Signature<AffinePoint>;
}

/** A group a member checked and may use: its secret and the viewing keys derived from it. */
export interface GroupMembership {
  readonly post: GroupPost;
  readonly secret: bigint;
  readonly viewing: FullViewingKey;
  /** The position of this member's copy in `post.copies`. */
  readonly copy: number;
}

const isField = (v: bigint): boolean => v >= 0n && v < FR_MODULUS;

function assertWellFormed(post: UnsignedGroupPost): void {
  const n = post.copies.length;
  if (n < 1 || n > MAX_GROUP_MEMBERS)
    throw new GroupError(
      "MALFORMED",
      `a post carries ${n} copies; a group has 1 to ${MAX_GROUP_MEMBERS} members`,
    );
  if (
    !Number.isInteger(post.threshold) ||
    post.threshold < 1 ||
    post.threshold > n
  )
    throw new GroupError(
      "MALFORMED",
      `threshold ${post.threshold} is not in [1, ${n}]`,
    );
  for (const [role, p] of [
    ["group key", post.gpk],
    ["NK", post.NK],
    ["V", post.V],
  ] as const)
    if (!isOnCurve(p))
      throw new GroupError(
        "MALFORMED",
        `the post's ${role} is not on Grumpkin`,
      );
  for (const [role, w] of [
    ["transcript digest", post.transcriptDigest],
    ["secret commitment", post.secretCommit],
  ] as const)
    if (!isField(w))
      throw new GroupError(
        "MALFORMED",
        `the post's ${role} is not a canonical field element`,
      );
  post.copies.forEach((c, i) => {
    if (!isField(c.ephX) || !isField(c.sealed) || c.ephX === 0n)
      throw new GroupError(
        "MALFORMED",
        `copy ${i} holds a word that is zero or not a canonical field element`,
      );
  });
  if (post.doorKeys.length !== n)
    throw new GroupError(
      "MALFORMED",
      `a post carries ${post.doorKeys.length} door keys for ${n} copies; each member brings one`,
    );
  try {
    assertGroupDoor(groupDoorOf(post));
  } catch (cause) {
    if (cause instanceof GroupDoorError || cause instanceof TypeError)
      throw new GroupError("MALFORMED", `the post's door: ${cause.message}`);
    throw cause;
  }
}

/** The group's hash-only door on its pool: what every group address's recovery word commits to. */
export function groupDoorOf(post: UnsignedGroupPost): GroupDoor {
  return {
    pool: post.pool,
    threshold: post.threshold,
    doorKeys: post.doorKeys,
  };
}

/** Folds the door keys in order, so the binding fixes every member's door key and its position. */
export async function groupDoorKeysDigest(
  doorKeys: readonly bigint[],
): Promise<bigint> {
  let acc = 0n;
  for (const k of doorKeys)
    acc = await kdf(KEY_LABELS.GROUP_DOOR_KEYS, [acc, k]);
  return acc;
}

export async function groupSecretCommit(
  secret: bigint,
  gpk: AffinePoint,
): Promise<bigint> {
  return kdf(KEY_LABELS.GROUP_SECRET, [secret, gpk.x, gpk.y]);
}

/** Folds the copies in order, so the binding fixes every copy and the member count. */
export async function groupCopiesDigest(
  copies: readonly GroupCopy[],
): Promise<bigint> {
  let acc = 0n;
  for (const c of copies)
    acc = await kdf(KEY_LABELS.GROUP_COPIES, [acc, c.ephX, c.sealed]);
  return acc;
}

/** The message the group key signs: the group's points, the secret's commitment, the copies, where they post, and
 *  the group's door (its pool and every member's door key). */
export async function groupBindingMessage(
  post: UnsignedGroupPost,
  at: GroupDeployment,
): Promise<bigint> {
  assertWellFormed(post);
  return kdf(KEY_LABELS.GROUP_BIND, [
    at.chainId,
    at.board,
    post.gpk.x,
    post.gpk.y,
    BigInt(post.threshold),
    BigInt(post.copies.length),
    post.transcriptDigest,
    post.secretCommit,
    post.NK.x,
    post.NK.y,
    post.V.x,
    post.V.y,
    await groupCopiesDigest(post.copies),
    BigInt(getAddress(post.pool)),
    await groupDoorKeysDigest(post.doorKeys),
  ]);
}

/** What member `copy` signs under its copy key: the binding and its own position in the post. */
export async function groupAckMessage(
  binding: bigint,
  copy: number,
): Promise<bigint> {
  return kdf(KEY_LABELS.GROUP_ACK, [binding, BigInt(copy)]);
}

/** Copy `copy`'s ack verifies under `copyKey`; false for a missing or malformed ack. */
export async function groupAckHolds(
  post: AcknowledgedGroupPost,
  at: GroupDeployment,
  copy: number,
  copyKey: AffinePoint,
): Promise<boolean> {
  if (post.acks.length !== post.copies.length) return false;
  const ack = post.acks[copy];
  if (ack === undefined) return false;
  return schnorrVerify(
    copyKey,
    ack,
    await groupAckMessage(await groupBindingMessage(post, at), copy),
  );
}

async function copyPad(
  shared: bigint,
  ephX: bigint,
  gpk: AffinePoint,
): Promise<bigint> {
  return kdf(KEY_LABELS.GROUP_COPY_PAD, [shared, ephX, gpk.x]);
}

/** Seals the secret to one member's copy key under a fresh ephemeral. */
export async function sealGroupCopy(
  secret: bigint,
  gpk: AffinePoint,
  copyKey: AffinePoint,
): Promise<GroupCopy> {
  if (!isOnCurve(copyKey))
    throw new GroupError("MALFORMED", "a member's copy key is not on Grumpkin");
  const e = randomGrumpkinScalar();
  const eph = await fixedBase(e);
  const pad = await copyPad(await ecdhX(e, copyKey), eph.x, gpk);
  return { ephX: eph.x, sealed: (secret + pad) % FR_MODULUS };
}

/** The secret under copy `copy` if `copyKeySecret` opens it (its commitment matches), else null. */
export async function openGroupCopy(
  post: UnsignedGroupPost,
  copy: GroupCopy,
  copyKeySecret: bigint,
): Promise<bigint | null> {
  const eph = await pointFromX(copy.ephX);
  const pad = await copyPad(
    await ecdhX(copyKeySecret, eph),
    copy.ephX,
    post.gpk,
  );
  const secret = (copy.sealed - pad + FR_MODULUS) % FR_MODULUS;
  if (secret === 0n) return null;
  return (await groupSecretCommit(secret, post.gpk)) === post.secretCommit
    ? secret
    : null;
}

/** The secret's derived group points must equal the posted ones; this is what ties the copies to one group account. */
async function assertSecretMatchesPost(
  post: UnsignedGroupPost,
  secret: bigint,
): Promise<FullViewingKey> {
  if ((await groupSecretCommit(secret, post.gpk)) !== post.secretCommit)
    throw new GroupError(
      "SECRET_MISMATCH",
      "this member's copy holds a secret other than the one the post commits to; refuse the group",
    );
  const viewing = await deriveGroupViewing(secret, post.gpk);
  const NK = await fixedBase(viewing.nk);
  const V = await fixedBase(viewing.v);
  if (
    NK.x !== post.NK.x ||
    NK.y !== post.NK.y ||
    V.x !== post.V.x ||
    V.y !== post.V.y
  )
    throw new GroupError(
      "VIEW_MISMATCH",
      "the post's NK or V is not the one its committed secret derives; refuse the group",
    );
  return viewing;
}

/** Creator: draws the secret and builds the unsigned post, one copy per member in the order given, with each
 *  member's door key for `pool` in the same order. */
export async function createGroupPost(params: {
  gpk: AffinePoint;
  threshold: number;
  transcriptDigest: bigint;
  memberCopyKeys: readonly AffinePoint[];
  pool: string;
  memberDoorKeys: readonly bigint[];
}): Promise<{ post: UnsignedGroupPost; secret: bigint }> {
  if (!isOnCurve(params.gpk))
    throw new GroupError("MALFORMED", "the group key is not on Grumpkin");
  const secret = newGroupSecret();
  const viewing = await deriveGroupViewing(secret, params.gpk);
  const copies: GroupCopy[] = [];
  for (const key of params.memberCopyKeys)
    copies.push(await sealGroupCopy(secret, params.gpk, key));
  const post: UnsignedGroupPost = {
    gpk: params.gpk,
    threshold: params.threshold,
    transcriptDigest: params.transcriptDigest,
    secretCommit: await groupSecretCommit(secret, params.gpk),
    NK: await fixedBase(viewing.nk),
    V: await fixedBase(viewing.v),
    copies,
    pool: params.pool,
    doorKeys: params.memberDoorKeys,
  };
  assertWellFormed(post);
  return { post, secret };
}

export interface MemberExpectation {
  /** The group key this member's own DKG run produced. */
  readonly gpk: AffinePoint;
  /** The transcript digest every participant agreed on. */
  readonly transcriptDigest: bigint;
  /** The threshold t and participant count n this member's DKG run used. The post's threshold is the hash door's
   *  quorum inside every group owner, so a member acks and signs only the t and n its own run fixed. */
  readonly threshold: number;
  readonly members: number;
  readonly copyKeySecret: bigint;
  /** The pool this member joins the group on, and its own door key for it (`SeedRoot.groupDoorKey`). */
  readonly pool: string;
  readonly doorKey: bigint;
}

export interface SignerExpectation extends MemberExpectation {
  /** Every member's copy public key in post order, as each member broadcast it in the DKG round (not as the creator
   *  relays it): a signer checks every member's ack against these. */
  readonly memberCopyKeys: readonly AffinePoint[];
  /** Every member's door key in post order, as each member broadcast it beside its copy key. */
  readonly memberDoorKeys: readonly bigint[];
}

async function memberCheck(
  post: UnsignedGroupPost,
  expect: MemberExpectation | { copyKeySecret: bigint },
): Promise<{ secret: bigint; viewing: FullViewingKey; copy: number }> {
  assertWellFormed(post);
  if ("gpk" in expect) {
    if (expect.gpk.x !== post.gpk.x || expect.gpk.y !== post.gpk.y)
      throw new GroupError(
        "WRONG_GROUP_KEY",
        "the post names a group key other than the one this member's DKG run produced",
      );
    if (expect.transcriptDigest !== post.transcriptDigest)
      throw new GroupError(
        "WRONG_GROUP_KEY",
        "the post's transcript digest differs from the one this member agreed on",
      );
    if (
      post.threshold !== expect.threshold ||
      post.copies.length !== expect.members
    )
      throw new GroupError(
        "QUORUM_MISMATCH",
        `the post is ${post.threshold} of ${post.copies.length}; this member's DKG run fixed ${expect.threshold} of ${expect.members}, and the post's threshold is the hash door's quorum`,
      );
  }
  for (let i = 0; i < post.copies.length; i++) {
    const secret = await openGroupCopy(
      post,
      post.copies[i],
      expect.copyKeySecret,
    );
    if (secret === null) continue;
    if ("gpk" in expect) assertOwnDoor(post, expect, i);
    return {
      secret,
      viewing: await assertSecretMatchesPost(post, secret),
      copy: i,
    };
  }
  // A copy that opens under this key but to another secret fails the commitment check, so it lands here too.
  throw new GroupError(
    "NOT_A_MEMBER",
    "no copy in the post opens under this member's copy key to the committed secret; refuse to sign or use the group",
  );
}

/** The post's pool is the one this member joins on, and its door key sits at its own copy's position. */
function assertOwnDoor(
  post: UnsignedGroupPost,
  expect: MemberExpectation,
  copy: number,
): void {
  if (getAddress(post.pool) !== getAddress(expect.pool))
    throw new GroupError(
      "DOOR_MISMATCH",
      `the post names pool ${getAddress(post.pool)}; this member joins on ${getAddress(expect.pool)}`,
    );
  if (post.doorKeys[copy] !== expect.doorKey)
    throw new GroupError(
      "DOOR_MISMATCH",
      `the post's door key at copy ${copy} is not this member's; a group whose door this member cannot sign for is refused`,
    );
}

/**
 * The durable record of the one creation each copy key acknowledged, injected like the deposit counters' store (PSS
 * or a device store supplies it). `claim` must be durable before it resolves: two acknowledged posts of different
 * creations under one copy key make a seed-plus-chain restore refuse both.
 */
export interface GroupAckRecord {
  /** Stores `binding` as the creation the copy key `copyKey` acknowledged unless one is stored already, and resolves
   *  the stored binding. */
  claim(copyKey: AffinePoint, binding: bigint): Promise<bigint>;
}

/** A reference record for tests and single-process wallets; it forgets everything on restart. */
export class InMemoryGroupAckRecord implements GroupAckRecord {
  readonly #acked = new Map<string, bigint>();

  claim(copyKey: AffinePoint, binding: bigint): Promise<bigint> {
    const id = `${copyKey.x}:${copyKey.y}`;
    const stored = this.#acked.get(id);
    if (stored !== undefined) return Promise.resolve(stored);
    this.#acked.set(id, binding);
    return Promise.resolve(binding);
  }
}

/**
 * Member, after the creator's post reaches it: its own copy must open to the committed secret, which must derive
 * the posted points; only then does it sign its ack under its copy key. A copy key acknowledges one creation in its
 * life: `acks` records the binding first, the same binding signs again (a post that was lost), and another creation's
 * is refused with `ALREADY_ACKNOWLEDGED` (join it under the next copy key index).
 */
export async function acknowledgeGroupPost(
  post: UnsignedGroupPost,
  at: GroupDeployment,
  expect: MemberExpectation,
  acks: GroupAckRecord,
): Promise<SchnorrSignature> {
  const { copy } = await memberCheck(post, expect);
  const binding = await groupBindingMessage(post, at);
  const copyKey = await fixedBase(expect.copyKeySecret);
  if ((await acks.claim(copyKey, binding)) !== binding)
    throw new GroupError(
      "ALREADY_ACKNOWLEDGED",
      "this copy key already acknowledged another group creation; a second ack would make a seed-plus-chain restore refuse both, so join under the next copy key index",
    );
  return schnorrSignHedged(
    expect.copyKeySecret,
    await groupAckMessage(binding, copy),
  );
}

/**
 * Signer, before its FROST share: its own copy must open to the committed secret, that secret must derive the posted
 * points, and every member must have acknowledged its own copy. The message to sign comes only from this check, so a
 * signer cannot sign a split view, or a post with a bad copy for a member outside the quorum, by skipping it.
 */
export async function messageAfterCopyCheck(
  post: AcknowledgedGroupPost,
  at: GroupDeployment,
  expect: SignerExpectation,
): Promise<Uint8Array> {
  await memberCheck(post, expect);
  if (expect.memberCopyKeys.length !== post.copies.length)
    throw new GroupError(
      "MALFORMED",
      `the signer knows ${expect.memberCopyKeys.length} member copy keys but the post carries ${post.copies.length} copies`,
    );
  if (
    expect.memberDoorKeys.length !== post.doorKeys.length ||
    expect.memberDoorKeys.some((k, i) => k !== post.doorKeys[i])
  )
    throw new GroupError(
      "DOOR_MISMATCH",
      "the post's door keys differ from the ones the members broadcast; refuse to sign",
    );
  for (let i = 0; i < post.copies.length; i++)
    if (!(await groupAckHolds(post, at, i, expect.memberCopyKeys[i])))
      throw new GroupError(
        "UNACKNOWLEDGED",
        `member ${i} has not acknowledged its copy under its broadcast copy key; refuse to sign`,
      );
  return groupSigningMessage(post, at);
}

/** The 32-byte message the quorum signs. */
export async function groupSigningMessage(
  post: UnsignedGroupPost,
  at: GroupDeployment,
): Promise<Uint8Array> {
  return encodeMessage(await groupBindingMessage(post, at));
}

async function assertSigned(
  post: GroupPost,
  at: GroupDeployment,
): Promise<void> {
  const msg = await groupSigningMessage(post, at);
  const { R, z } = post.signature;
  if (
    !isOnCurve(R) ||
    z < 0n ||
    z >= GRUMPKIN_ORDER ||
    !(await verify(cs, post.gpk, msg, post.signature))
  )
    throw new GroupError(
      "BAD_SIGNATURE",
      "the group key's signature does not cover this post at this chain and board; refuse the group",
    );
}

/**
 * Member, before using a group: the signature by the group key covers this exact post at this deployment, this
 * member's copy opens to the committed secret, the secret derives the posted NK and V, and the copy carries this
 * member's own ack. The ack is what a stranger cannot forge: anyone can seal a secret to a copy key and sign the post
 * with a key of its own.
 */
export async function acceptGroupPost(
  post: GroupPost,
  at: GroupDeployment,
  expect: MemberExpectation | { copyKeySecret: bigint },
): Promise<GroupMembership> {
  await assertSigned(post, at);
  const { secret, viewing, copy } = await memberCheck(post, expect);
  if (
    !(await groupAckHolds(
      post,
      at,
      copy,
      await fixedBase(expect.copyKeySecret),
    ))
  )
    throw new GroupError(
      "UNACKNOWLEDGED",
      `copy ${copy} opens under this member's copy key but carries no ack by it; this member never accepted the post`,
    );
  return { post, secret, viewing, copy };
}

/** A stored copy (PSS) checked without the chain: the post it came with must still bind it. */
export async function acceptStoredGroup(
  post: GroupPost,
  at: GroupDeployment,
  secret: bigint,
): Promise<{ viewing: FullViewingKey }> {
  await assertSigned(post, at);
  return { viewing: await assertSecretMatchesPost(post, secret) };
}
