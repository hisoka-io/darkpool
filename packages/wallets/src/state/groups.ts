/**
 * Group secrets a member restores: from its PSS copy (seed plus PSS, no chain) or from the group board's posts (seed
 * plus chain, no PSS). Both paths check the group key's signed binding before a group is returned. With the pool's
 * history the member then restores each group's notes (`restoreGroupNotes`): a group spends as a key owner and derives
 * its change, payments and sender records from its own viewing secrets exactly as a personal account does from its
 * full viewing key (`tau_int` and `tau_out` keyed by the spend's first nullifier), so the same restore finds them.
 */
import { getAddress, Interface } from "ethers";
import {
  acceptGroupPost,
  acceptStoredGroup,
  type GroupDeployment,
  GroupError,
  type GroupMembership,
  type GroupPost,
  type GroupRefusal,
  groupAckHolds,
  groupBindingMessage,
  groupDoorOf,
  openGroupCopy,
} from "../frost/group.js";
import { groupRecoveryWords } from "../keys/account.js";
import { type SeedRoot } from "../keys/seed.js";
import { scanToGap } from "../keys/scan.js";
import { GrumpkinError } from "../note/grumpkin.js";
import type { ChainLog, LogSource } from "./chain.js";
import { type PoolHistory, PoolHistoryError } from "./history.js";
import { type RestoredAccount, restoreViewing } from "./restore.js";

/** GroupBoard.sol's one event. */
export const GROUP_EVENTS = new Interface([
  "event GroupCreated(tuple(uint256 gpkX, uint256 gpkY, uint256 threshold, uint256 transcriptDigest, uint256 secretCommit, uint256 nkX, uint256 nkY, uint256 vX, uint256 vY, uint256 sigRX, uint256 sigRY, uint256 sigZ, uint256[] copies, uint256[] acks, uint256 pool, uint256[] doorKeys) creation)",
]);

export interface GroupBoardRange {
  readonly chainId: bigint;
  readonly board: string;
  readonly fromBlock: number;
  readonly toBlock: number;
  readonly maxBlockSpan: number;
}

/** `GroupBoard.GroupCreation`: the calldata `post` takes and the event carries. `copies` is flat, two words a member;
 *  `acks` is flat, three words a member (`r.x`, `r.y`, `z`); `pool` is the pool's address as a word; `doorKeys` is one
 *  word a member. */
export interface GroupCreationWords {
  gpkX: bigint;
  gpkY: bigint;
  threshold: bigint;
  transcriptDigest: bigint;
  secretCommit: bigint;
  nkX: bigint;
  nkY: bigint;
  vX: bigint;
  vY: bigint;
  sigRX: bigint;
  sigRY: bigint;
  sigZ: bigint;
  copies: bigint[];
  acks: bigint[];
  pool: bigint;
  doorKeys: bigint[];
}

export function groupCreation(post: GroupPost): GroupCreationWords {
  return {
    gpkX: post.gpk.x,
    gpkY: post.gpk.y,
    threshold: BigInt(post.threshold),
    transcriptDigest: post.transcriptDigest,
    secretCommit: post.secretCommit,
    nkX: post.NK.x,
    nkY: post.NK.y,
    vX: post.V.x,
    vY: post.V.y,
    sigRX: post.signature.R.x,
    sigRY: post.signature.R.y,
    sigZ: post.signature.z,
    copies: post.copies.flatMap((c) => [c.ephX, c.sealed]),
    acks: post.acks.flatMap((a) => [a.r.x, a.r.y, a.z]),
    pool: BigInt(getAddress(post.pool)),
    doorKeys: [...post.doorKeys],
  };
}

function decodePost(log: ChainLog): GroupPost {
  const parsed = GROUP_EVENTS.parseLog({
    topics: [...log.topics],
    data: log.data,
  });
  if (parsed === null || parsed.name !== "GroupCreated")
    throw new PoolHistoryError(
      `block ${log.blockNumber} log ${log.index} from the group board is not a GroupCreated event`,
    );
  const c = parsed.args[0] as GroupCreationWords;
  const flat = [...c.copies];
  if (flat.length % 2 !== 0)
    throw new PoolHistoryError(
      `block ${log.blockNumber} log ${log.index} carries ${flat.length} copy words; each copy is two`,
    );
  const copies = [];
  for (let i = 0; i + 1 < flat.length; i += 2)
    copies.push({ ephX: flat[i], sealed: flat[i + 1] });
  const ackWords = [...c.acks];
  if (ackWords.length !== 3 * copies.length)
    throw new PoolHistoryError(
      `block ${log.blockNumber} log ${log.index} carries ${ackWords.length} ack words for ${copies.length} copies; each ack is three`,
    );
  const acks = [];
  for (let i = 0; i < ackWords.length; i += 3)
    acks.push({
      r: { x: ackWords[i], y: ackWords[i + 1] },
      z: ackWords[i + 2],
    });
  if (c.pool >> 160n !== 0n)
    throw new PoolHistoryError(
      `block ${log.blockNumber} log ${log.index} names pool word 0x${c.pool.toString(16)}, wider than an address`,
    );
  return {
    gpk: { x: c.gpkX, y: c.gpkY },
    threshold: Number(c.threshold),
    transcriptDigest: c.transcriptDigest,
    secretCommit: c.secretCommit,
    NK: { x: c.nkX, y: c.nkY },
    V: { x: c.vX, y: c.vY },
    copies,
    acks,
    signature: { R: { x: c.sigRX, y: c.sigRY }, z: c.sigZ },
    pool: getAddress(`0x${c.pool.toString(16).padStart(40, "0")}`),
    doorKeys: [...c.doorKeys],
  };
}

/** Every post on the board in the range, in log order. A removed (reorged) log fails the read. */
export async function readGroupPosts(
  source: LogSource,
  range: GroupBoardRange,
): Promise<GroupPost[]> {
  if (!Number.isInteger(range.maxBlockSpan) || range.maxBlockSpan < 1)
    throw new PoolHistoryError(
      `maxBlockSpan ${range.maxBlockSpan} must be a positive integer`,
    );
  if (range.toBlock < range.fromBlock)
    throw new PoolHistoryError(
      `toBlock ${range.toBlock} is before fromBlock ${range.fromBlock}`,
    );
  const board = getAddress(range.board);
  const posts: GroupPost[] = [];
  for (let from = range.fromBlock; from <= range.toBlock; ) {
    const to = Math.min(from + range.maxBlockSpan - 1, range.toBlock);
    const logs = [
      ...(await source.getLogs({
        address: [board],
        fromBlock: from,
        toBlock: to,
      })),
    ].sort((a, b) => a.blockNumber - b.blockNumber || a.index - b.index);
    for (const log of logs) {
      if (log.removed)
        throw new PoolHistoryError(
          `block ${log.blockNumber} log ${log.index} from the group board was removed by a reorg; read again`,
        );
      if (getAddress(log.address) !== board)
        throw new PoolHistoryError(
          `block ${log.blockNumber} log ${log.index} comes from ${log.address}, not the group board ${board}`,
        );
      posts.push(decodePost(log));
    }
    from = to + 1;
  }
  return posts;
}

export interface RestoredGroup {
  readonly copyIndex: bigint;
  readonly membership: GroupMembership;
}

export type GroupRestoreRefusal = GroupRefusal | "CONFLICTING_POSTS";

/** A copy that opened under one of this seed's copy keys but whose post a member must not use. */
export interface RefusedGroupCopy {
  readonly copyIndex: bigint;
  readonly post: number;
  readonly reason: GroupRestoreRefusal;
}

export interface GroupRestore {
  readonly groups: readonly RestoredGroup[];
  readonly refused: readonly RefusedGroupCopy[];
  /** The index the member's next group creation takes. */
  readonly nextCopyIndex: bigint;
}

async function openingCopy(
  post: GroupPost,
  keySecret: bigint,
): Promise<number | null> {
  for (let c = 0; c < post.copies.length; c++) {
    try {
      if ((await openGroupCopy(post, post.copies[c], keySecret)) !== null)
        return c;
    } catch (cause) {
      if (cause instanceof GrumpkinError) continue;
      throw cause;
    }
  }
  return null;
}

/**
 * Seed plus chain: scans copy keys 0, 1, ... to the `groupCopy` gap and tries each against every post. A copy that
 * opens under a key counts only if it carries the key's own ack: anyone can seal a secret to a copy public key and
 * sign the post with a key of its own, but only the key's holder can ack. Such a post is refused as `UNACKNOWLEDGED`
 * and neither marks the key used nor displaces a real group. Re-posts of one creation share its binding and restore
 * once. Acknowledged posts of two different creations under one key are all refused as conflicting.
 * A post whose door key at the copy's position is not this seed's own for the post's pool is refused as
 * `DOOR_MISMATCH`.
 */
export async function restoreGroups(
  seed: SeedRoot,
  posts: readonly GroupPost[],
  at: GroupDeployment,
): Promise<GroupRestore> {
  const groups: RestoredGroup[] = [];
  const refused: RefusedGroupCopy[] = [];
  let highest: bigint | null = null;
  const scan = await scanToGap("groupCopy", async (i) => {
    const key = await seed.groupCopyKey(i, highest);
    const accepted: {
      post: number;
      binding: bigint;
      membership: GroupMembership;
    }[] = [];
    let used = false;
    for (let p = 0; p < posts.length; p++) {
      const copy = await openingCopy(posts[p], key.secret);
      if (copy === null) continue;
      try {
        if (!(await groupAckHolds(posts[p], at, copy, key.publicKey))) {
          refused.push({ copyIndex: i, post: p, reason: "UNACKNOWLEDGED" });
          continue;
        }
        used = true;
        const door = await seed.groupDoorKey(
          i,
          at.chainId,
          posts[p].pool,
          highest,
        );
        if (posts[p].doorKeys[copy] !== door.doorKey) {
          refused.push({ copyIndex: i, post: p, reason: "DOOR_MISMATCH" });
          continue;
        }
        accepted.push({
          post: p,
          binding: await groupBindingMessage(posts[p], at),
          membership: await acceptGroupPost(posts[p], at, {
            copyKeySecret: key.secret,
          }),
        });
      } catch (cause) {
        if (!(cause instanceof GroupError)) throw cause;
        refused.push({ copyIndex: i, post: p, reason: cause.reason });
      }
    }
    if (
      accepted.length > 0 &&
      accepted.every((a) => a.binding === accepted[0].binding)
    )
      groups.push({ copyIndex: i, membership: accepted[0].membership });
    else
      for (const a of accepted)
        refused.push({
          copyIndex: i,
          post: a.post,
          reason: "CONFLICTING_POSTS",
        });
    if (used) highest = i;
    return used;
  });
  return {
    groups,
    refused,
    nextCopyIndex: scan.highest === null ? 0n : scan.highest + 1n,
  };
}

/** A member's PSS copy of one group: the secret, the copy key index it took and the signed post. */
export interface GroupRecord {
  readonly copyIndex: bigint;
  readonly copy: number;
  readonly secret: bigint;
  readonly post: GroupPost;
  readonly at: GroupDeployment;
}

/** The PSS row set for group copies; PSS encrypts it under the seed's state key. */
export interface GroupSecretStore {
  save(record: GroupRecord): Promise<void>;
  all(): Promise<readonly GroupRecord[]>;
}

/** Seed plus PSS: every stored group, each re-checked against its signed post; a record that fails is refused. */
export async function restoreGroupsFromStore(
  store: GroupSecretStore,
): Promise<{ groups: RestoredGroup[]; refused: RefusedGroupCopy[] }> {
  const groups: RestoredGroup[] = [];
  const refused: RefusedGroupCopy[] = [];
  const records = await store.all();
  for (let r = 0; r < records.length; r++) {
    const record = records[r];
    try {
      const { viewing } = await acceptStoredGroup(
        record.post,
        record.at,
        record.secret,
      );
      groups.push({
        copyIndex: record.copyIndex,
        membership: {
          post: record.post,
          secret: record.secret,
          viewing,
          copy: record.copy,
        },
      });
    } catch (cause) {
      if (!(cause instanceof GroupError)) throw cause;
      refused.push({
        copyIndex: record.copyIndex,
        post: r,
        reason: cause.reason,
      });
    }
  }
  return { groups, refused };
}

/** Writes a checked membership to PSS; the copy key index rides along so a restore resumes past it. */
export async function storeGroup(
  store: GroupSecretStore,
  membership: GroupMembership,
  copyIndex: bigint,
  at: GroupDeployment,
): Promise<void> {
  await store.save({
    copyIndex,
    copy: membership.copy,
    secret: membership.secret,
    post: membership.post,
    at,
  });
}

/** One restored group with its notes on one pool: its `account` is the copy key index the member joined under. */
export interface RestoredGroupNotes extends RestoredGroup {
  readonly notes: RestoredAccount;
}

/**
 * Seed plus chain, no PSS: every group the seed's copy keys restore from the board's `posts` whose door names the pool
 * `history` was read from, each with its notes there, restored from the group's viewing secrets and its door's recovery
 * words. A group's door is per pool, so a group posted for another pool has no address here and is left out. Payments
 * to the group's addresses, its change and its removal sweep come back as for a personal account; groups hold no
 * keystore account.
 */
export async function restoreGroupNotes(
  seed: SeedRoot,
  posts: readonly GroupPost[],
  at: GroupDeployment,
  history: PoolHistory,
): Promise<{
  groups: RestoredGroupNotes[];
  refused: readonly RefusedGroupCopy[];
  nextCopyIndex: bigint;
}> {
  const found = await restoreGroups(seed, posts, at);
  const groups: RestoredGroupNotes[] = [];
  for (const g of found.groups.filter(
    (f) => getAddress(f.membership.post.pool) === getAddress(history.pool),
  ))
    groups.push({
      ...g,
      notes: await restoreViewing(
        g.membership.viewing,
        {
          account: g.copyIndex,
          words: groupRecoveryWords(
            g.membership.viewing,
            groupDoorOf(g.membership.post),
          ),
          accounts: [],
        },
        history,
      ),
    });
  return { groups, refused: found.refused, nextCopyIndex: found.nextCopyIndex };
}
