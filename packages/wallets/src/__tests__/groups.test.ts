import { describe, expect, it } from "vitest";
import { Fr } from "@aztec/foundation/fields";
import {
  type FeldmanReveal,
  GjkrError,
  type GjkrKeyShare,
  type GjkrTranscriptView,
  GroupError,
  type GroupPost,
  InMemoryGroupAckRecord,
  type PedersenDeal,
  type UnsignedGroupPost,
  acceptGroupPost,
  acknowledgeGroupPost,
  createGroupPost,
  groupDoorOf,
  encodeGrumpkinMessage,
  gjkrAssertAgreement,
  gjkrDeal,
  gjkrQualify,
  gjkrReveal,
  gjkrTranscriptDigest,
  gjkrVerifyPedersenShare,
  groupAckMessage,
  groupBindingMessage,
  groupSigningMessage,
  messageAfterCopyCheck,
  groupAddress,
  groupSpendKey,
  groupSpendSignature,
  openGroupCopy,
  sealGroupCopy,
} from "../frost/index.js";
import { deriveAddress } from "../keys/account.js";
import {
  type GroupDoorKey,
  SeedRoot,
  addressGenerationKey,
  addressViewingKey,
  deriveGroupViewing,
  incomingViewingKey,
  newGroupSecret,
} from "../keys/index.js";
import { type AffinePoint, FR_MODULUS, fixedBase } from "../note/grumpkin.js";
import {
  GROUP_EVENTS,
  groupCreation,
  type GroupRecord,
  type GroupSecretStore,
  readGroupPosts,
  restoreGroupNotes,
  restoreGroups,
  restoreGroupsFromStore,
  storeGroup,
} from "../state/index.js";
import type { ChainLog } from "../state/chain.js";
import { schnorrSignHedged, schnorrVerify } from "../note/grumpkin.js";
import {
  localFrostSign,
  localGroupSpendSign,
  localSignGroupPost,
  runLocalGroupCreation,
  runLocalGroupDkg,
} from "../unsafe-sim/index.js";
import { LiveWallet, SimulatedPool, TEST_POOL } from "./helpers/pool";

const PARTICIPANTS = [1n, 2n, 3n];
const T = 2;
const CONTEXT = 0x9a71n;
const AT = {
  chainId: 31337n,
  board: 0x5fbdb2315678afecb367f032d93f642f64180aa3n,
};
const PHRASES = [
  "test test test test test test test test test test test junk",
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
  "legal winner thank year wave sausage worth useful legal winner thank yellow",
];

/** Each seed's door key for the group it joins under copy key `index` on the test pool. */
function doorKeysOf(
  seeds: readonly SeedRoot[],
  index: bigint = 0n,
): Promise<GroupDoorKey[]> {
  return Promise.all(
    seeds.map((s) =>
      s.groupDoorKey(
        index,
        AT.chainId,
        TEST_POOL,
        index === 0n ? null : index - 1n,
      ),
    ),
  );
}

interface Ceremony {
  keys: GjkrKeyShare[];
  digest: bigint;
  threshold: number;
  members: number;
}

function viewOf(
  deals: PedersenDeal[],
  qual: bigint[],
  reveals: FeldmanReveal[],
): GjkrTranscriptView {
  return {
    participants: PARTICIPANTS,
    t: T,
    context: CONTEXT,
    pedersen: new Map(deals.map((d) => [d.dealer, d.pedersen])),
    complaints: new Map(),
    answers: new Map(),
    qual,
    reveals,
  };
}

async function honestDkg(): Promise<Ceremony> {
  const dkg = await runLocalGroupDkg(PARTICIPANTS, T, CONTEXT);
  return { ...dkg, keys: [...dkg.keys] };
}

function frostSign(
  keys: GjkrKeyShare[],
  signers: bigint[],
  messageFor: (id: bigint) => Promise<Uint8Array>,
): Promise<{ R: AffinePoint; z: bigint }> {
  return localFrostSign(keys, signers, T, messageFor);
}

interface Group {
  ceremony: Ceremony;
  seeds: SeedRoot[];
  copySecrets: bigint[];
  copyPublic: AffinePoint[];
  doors: GroupDoorKey[];
  post: GroupPost;
  secret: bigint;
}

/** Acks every member that accepts its copy; a member whose copy fails gets an ack forged under a stranger's key. */
async function acksWithForgery(
  post: UnsignedGroupPost,
  ceremony: Ceremony,
  copySecrets: bigint[],
  doorKeys: readonly bigint[],
): Promise<GroupPost["acks"]> {
  const acks = [];
  for (let i = 0; i < copySecrets.length; i++) {
    try {
      acks.push(
        await acknowledgeGroupPost(
          post,
          AT,
          {
            gpk: ceremony.keys[0].groupKey,
            transcriptDigest: ceremony.digest,
            threshold: ceremony.threshold,
            members: ceremony.members,
            copyKeySecret: copySecrets[i],
            pool: TEST_POOL,
            doorKey: doorKeys[i],
          },
          new InMemoryGroupAckRecord(),
        ),
      );
    } catch (cause) {
      if (!(cause instanceof GroupError)) throw cause;
      acks.push(
        await schnorrSignHedged(
          newGroupSecret(),
          await groupAckMessage(await groupBindingMessage(post, AT), i),
        ),
      );
    }
  }
  return acks;
}

async function createGroup(
  tamper?: (p: UnsignedGroupPost, secret: bigint) => Promise<UnsignedGroupPost>,
): Promise<Group> {
  const ceremony = await honestDkg();
  const seeds = await Promise.all(PHRASES.map((p) => SeedRoot.fromMnemonic(p)));
  const copyKeys = await Promise.all(
    seeds.map((s) => s.groupCopyKey(0n, null)),
  );
  const doors = await doorKeysOf(seeds);
  const created = await createGroupPost({
    gpk: ceremony.keys[0].groupKey,
    threshold: T,
    transcriptDigest: ceremony.digest,
    memberCopyKeys: copyKeys.map((k) => k.publicKey),
    pool: TEST_POOL,
    memberDoorKeys: doors.map((d) => d.doorKey),
  });
  const copySecrets = copyKeys.map((k) => k.secret);
  let post: GroupPost;
  if (tamper === undefined) {
    post = await localSignGroupPost({
      dkg: ceremony,
      copyKeys,
      doorKeys: doors,
      acks: copyKeys.map(() => new InMemoryGroupAckRecord()),
      post: created.post,
      threshold: T,
      signers: [1n, 2n],
      at: AT,
    });
  } else {
    // The creator colludes with signers 1 and 2: they sign the binding without the signer checks.
    const unsigned = await tamper(created.post, created.secret);
    const acknowledged = {
      ...unsigned,
      acks: await acksWithForgery(
        unsigned,
        ceremony,
        copySecrets,
        doors.map((d) => d.doorKey),
      ),
    };
    const signature = await frostSign(ceremony.keys, [1n, 2n], () =>
      groupSigningMessage(acknowledged, AT),
    );
    post = { ...acknowledged, signature };
  }
  return {
    ceremony,
    seeds,
    copySecrets,
    copyPublic: copyKeys.map((k) => k.publicKey),
    doors,
    post,
    secret: created.secret,
  };
}

function expectation(g: Group, member: number) {
  return {
    gpk: g.ceremony.keys[0].groupKey,
    transcriptDigest: g.ceremony.digest,
    threshold: g.ceremony.threshold,
    members: g.ceremony.members,
    copyKeySecret: g.copySecrets[member],
    pool: TEST_POOL,
    doorKey: g.doors[member].doorKey,
  };
}

function signerExpectation(g: Group, member: number) {
  return {
    ...expectation(g, member),
    memberCopyKeys: g.copyPublic,
    memberDoorKeys: g.doors.map((d) => d.doorKey),
  };
}

class MemoryGroupStore implements GroupSecretStore {
  rows: GroupRecord[] = [];
  async save(record: GroupRecord): Promise<void> {
    this.rows.push(record);
  }
  async all(): Promise<readonly GroupRecord[]> {
    return this.rows;
  }
}

function boardLog(post: GroupPost, block: number): ChainLog {
  const encoded = GROUP_EVENTS.encodeEventLog("GroupCreated", [
    groupCreation(post),
  ]);
  return {
    address: "0x5FbDB2315678afecb367f032d93F642f64180aa3",
    blockNumber: block,
    index: 0,
    removed: false,
    topics: encoded.topics,
    data: encoded.data,
  };
}

describe("GJKR transcript digest", () => {
  it("equal views agree; a dealer that splits its broadcast is caught by the digest, not by the share checks", async () => {
    const runs = PARTICIPANTS.map((id) => gjkrDeal(id, PARTICIPANTS, T));
    const deals = runs.map((r) => r.deal);
    // Dealer 3 deals participant 2 from a second polynomial and shows it that polynomial's commitments.
    const second = gjkrDeal(3n, PARTICIPANTS, T).deal;
    const send2 = second.shares.get(2n);
    if (send2 === undefined) throw new Error("no share");
    expect(gjkrVerifyPedersenShare(2n, send2, second.pedersen, T)).toBe(true);
    const qual = gjkrQualify(deals, T, new Map(), new Map());
    const reveals: FeldmanReveal[] = [];
    for (const r of runs) reveals.push(await gjkrReveal(r.secret, CONTEXT));
    const honest = await gjkrTranscriptDigest(viewOf(deals, qual, reveals));
    const splitDeals = deals.map((d) => (d.dealer === 3n ? second : d));
    const seenBy2 = await gjkrTranscriptDigest(
      viewOf(splitDeals, qual, reveals),
    );
    expect(seenBy2).not.toBe(honest);
    const reports = new Map([
      [1n, honest],
      [2n, seenBy2],
      [3n, honest],
    ]);
    expect(() =>
      gjkrAssertAgreement(1n, honest, PARTICIPANTS, reports),
    ).toThrow(/different transcript from 2/);
    expect(() =>
      gjkrAssertAgreement(2n, seenBy2, PARTICIPANTS, reports),
    ).toThrow(/different transcript from 1, 3/);
    expect(() =>
      gjkrAssertAgreement(1n, honest, PARTICIPANTS, new Map([[2n, honest]])),
    ).toThrow(GjkrError);
    expect(() =>
      gjkrAssertAgreement(
        1n,
        honest,
        PARTICIPANTS,
        new Map([
          [2n, honest],
          [3n, honest],
        ]),
      ),
    ).not.toThrow();
  });

  it("the digest moves with every broadcast field", async () => {
    const runs = PARTICIPANTS.map((id) => gjkrDeal(id, PARTICIPANTS, T));
    const deals = runs.map((r) => r.deal);
    const qual = gjkrQualify(deals, T, new Map(), new Map());
    const reveals: FeldmanReveal[] = [];
    for (const r of runs) reveals.push(await gjkrReveal(r.secret, CONTEXT));
    const base = viewOf(deals, qual, reveals);
    const d0 = await gjkrTranscriptDigest(base);
    const variants: GjkrTranscriptView[] = [
      { ...base, context: CONTEXT + 1n },
      { ...base, qual: qual.slice(1) },
      { ...base, complaints: new Map([[1n, [2n]]]) },
      {
        ...base,
        answers: new Map([[1n, new Map([[2n, { s: 1n, sPrime: 2n }]])]]),
      },
      {
        ...base,
        reveals: reveals.map((r, i) =>
          i === 0 ? { ...r, pop: { ...r.pop, z: r.pop.z + 1n } } : r,
        ),
      },
    ];
    for (const v of variants)
      expect(await gjkrTranscriptDigest(v)).not.toBe(d0);
    const reordered = { ...base, reveals: [...reveals].reverse() };
    expect(await gjkrTranscriptDigest(reordered)).toBe(d0);
  });
});

describe("group creation", () => {
  it("every member opens the same secret, bound to the group key, and derives the group's nk and viewing keys", async () => {
    const g = await createGroup();
    const expected = await deriveGroupViewing(g.secret, g.post.gpk);
    for (let m = 0; m < 3; m++) {
      const membership = await acceptGroupPost(g.post, AT, expectation(g, m));
      expect(membership.secret).toBe(g.secret);
      expect(membership.copy).toBe(m);
      expect(membership.viewing).toEqual(expected);
      expect(await fixedBase(membership.viewing.nk)).toEqual(g.post.NK);
    }
    expect(g.post.copies).toHaveLength(3);
  });

  it("a member handed a different secret refuses, and an honest signer refuses a post that member never acked", async () => {
    const g = await createGroup(async (post) => {
      const copies = [...post.copies];
      copies[2] = await sealGroupCopy(
        newGroupSecret(),
        post.gpk,
        await fixedBase(
          (
            await (
              await SeedRoot.fromMnemonic(PHRASES[2])
            ).groupCopyKey(0n, null)
          ).secret,
        ),
      );
      return { ...post, copies };
    });
    await expect(
      acceptGroupPost(g.post, AT, expectation(g, 2)),
    ).rejects.toMatchObject({
      reason: "NOT_A_MEMBER",
    });
    for (const m of [0, 1])
      expect(
        (await acceptGroupPost(g.post, AT, expectation(g, m))).secret,
      ).toBe(g.secret);
    await expect(
      messageAfterCopyCheck(g.post, AT, signerExpectation(g, 2)),
    ).rejects.toMatchObject({ reason: "NOT_A_MEMBER" });
    // A quorum of the creator's colluders can sign it, but no honest signer does: the member's ack is missing.
    for (const m of [0, 1])
      await expect(
        messageAfterCopyCheck(g.post, AT, signerExpectation(g, m)),
      ).rejects.toMatchObject({ reason: "UNACKNOWLEDGED" });
  });

  it("an honest signer signs only when every member acked its own copy under its broadcast key", async () => {
    const g = await createGroup();
    expect(
      await messageAfterCopyCheck(g.post, AT, signerExpectation(g, 0)),
    ).toEqual(await groupSigningMessage(g.post, AT));
    const acks = [...g.post.acks];
    acks[2] = acks[1];
    await expect(
      messageAfterCopyCheck({ ...g.post, acks }, AT, signerExpectation(g, 0)),
    ).rejects.toMatchObject({ reason: "UNACKNOWLEDGED" });
    await expect(
      messageAfterCopyCheck(
        { ...g.post, acks: g.post.acks.slice(0, 2) },
        AT,
        signerExpectation(g, 0),
      ),
    ).rejects.toMatchObject({ reason: "UNACKNOWLEDGED" });
    const keys = [...g.copyPublic];
    keys[2] = await fixedBase(13n);
    await expect(
      messageAfterCopyCheck(g.post, AT, {
        ...signerExpectation(g, 0),
        memberCopyKeys: keys,
      }),
    ).rejects.toMatchObject({ reason: "UNACKNOWLEDGED" });
  });

  it("a creator cannot give one member a consistent second view: the quorum's copies refuse to sign it", async () => {
    const ceremony = await honestDkg();
    const seeds = await Promise.all(
      PHRASES.map((p) => SeedRoot.fromMnemonic(p)),
    );
    const keys = await Promise.all(seeds.map((s) => s.groupCopyKey(0n, null)));
    const doors = await doorKeysOf(seeds);
    const params = {
      gpk: ceremony.keys[0].groupKey,
      threshold: T,
      transcriptDigest: ceremony.digest,
      memberCopyKeys: keys.map((k) => k.publicKey),
      pool: TEST_POOL,
      memberDoorKeys: doors.map((d) => d.doorKey),
    };
    const real = await createGroupPost(params);
    const other = await createGroupPost(params);
    // The view for member 2 only: its copy matches `other`, members 1 and 3 still hold `real`'s secret.
    const forged: UnsignedGroupPost = {
      ...other.post,
      copies: [real.post.copies[0], other.post.copies[1], real.post.copies[2]],
    };
    const exp = (m: number) => ({
      gpk: ceremony.keys[0].groupKey,
      transcriptDigest: ceremony.digest,
      threshold: ceremony.threshold,
      members: ceremony.members,
      copyKeySecret: keys[m].secret,
      memberCopyKeys: keys.map((k) => k.publicKey),
      pool: TEST_POOL,
      doorKey: doors[m].doorKey,
      memberDoorKeys: doors.map((d) => d.doorKey),
    });
    await expect(
      messageAfterCopyCheck({ ...forged, acks: [] }, AT, exp(0)),
    ).rejects.toMatchObject({
      reason: "NOT_A_MEMBER",
    });
    await expect(
      messageAfterCopyCheck({ ...forged, acks: [] }, AT, exp(2)),
    ).rejects.toMatchObject({
      reason: "NOT_A_MEMBER",
    });
    // Signed by anything but the quorum, member 2 refuses it.
    const selfSigned: GroupPost = {
      ...forged,
      acks: [],
      signature: { R: await fixedBase(5n), z: 7n },
    };
    await expect(acceptGroupPost(selfSigned, AT, exp(1))).rejects.toMatchObject(
      {
        reason: "BAD_SIGNATURE",
      },
    );
  });

  it("a signer refuses a post whose NK or V is not what the committed secret derives", async () => {
    const ceremony = await honestDkg();
    const seeds = await Promise.all(
      PHRASES.map((p) => SeedRoot.fromMnemonic(p)),
    );
    const keys = await Promise.all(seeds.map((s) => s.groupCopyKey(0n, null)));
    const doors = await doorKeysOf(seeds);
    const created = await createGroupPost({
      gpk: ceremony.keys[0].groupKey,
      threshold: T,
      transcriptDigest: ceremony.digest,
      memberCopyKeys: keys.map((k) => k.publicKey),
      pool: TEST_POOL,
      memberDoorKeys: doors.map((d) => d.doorKey),
    });
    const exp = {
      gpk: ceremony.keys[0].groupKey,
      transcriptDigest: ceremony.digest,
      threshold: ceremony.threshold,
      members: ceremony.members,
      copyKeySecret: keys[0].secret,
      memberCopyKeys: keys.map((k) => k.publicKey),
      pool: TEST_POOL,
      doorKey: doors[0].doorKey,
      memberDoorKeys: doors.map((d) => d.doorKey),
    };
    for (const swapped of [
      { ...created.post, NK: await fixedBase(11n) },
      { ...created.post, V: await fixedBase(12n) },
    ])
      await expect(
        messageAfterCopyCheck({ ...swapped, acks: [] }, AT, exp),
      ).rejects.toMatchObject({ reason: "VIEW_MISMATCH" });
  });

  it("refuses a post replayed on another chain or board, or naming another group key", async () => {
    const g = await createGroup();
    await expect(
      acceptGroupPost(g.post, { ...AT, chainId: 1n }, expectation(g, 0)),
    ).rejects.toMatchObject({ reason: "BAD_SIGNATURE" });
    await expect(
      acceptGroupPost(
        g.post,
        { ...AT, board: AT.board + 1n },
        expectation(g, 0),
      ),
    ).rejects.toMatchObject({ reason: "BAD_SIGNATURE" });
    await expect(
      acceptGroupPost(g.post, AT, {
        ...expectation(g, 0),
        gpk: await fixedBase(9n),
      }),
    ).rejects.toMatchObject({ reason: "WRONG_GROUP_KEY" });
    await expect(
      acceptGroupPost(g.post, AT, {
        ...expectation(g, 0),
        transcriptDigest: g.ceremony.digest + 1n,
      }),
    ).rejects.toMatchObject({ reason: "WRONG_GROUP_KEY" });
  });

  it("no viewing export of any member opens a group copy", async () => {
    const g = await createGroup();
    for (const seed of g.seeds) {
      const scalars: bigint[] = [];
      for (const k of [0n, 1n]) {
        const spending = await seed.account(k, k === 0n ? null : 0n);
        const fvk = spending.fullViewingKey;
        const ivk = await incomingViewingKey(fvk);
        const agk = addressGenerationKey(ivk);
        for (const tier of [fvk, ivk, agk])
          for (const v of Object.values(tier))
            if (typeof v === "bigint") scalars.push(v);
        for (const d of [0n, 1n, 2n])
          scalars.push(
            (
              await addressViewingKey(
                ivk,
                await deriveAddress(
                  agk,
                  spending.recovery(TEST_POOL),
                  AT.chainId,
                  d,
                ),
              )
            ).vd,
          );
      }
      scalars.push(
        BigInt(`0x${Buffer.from(await seed.stateKey()).toString("hex")}`) %
          FR_MODULUS,
      );
      expect(scalars.length).toBeGreaterThan(10);
      for (const s of scalars) {
        if (s === 0n) continue;
        for (const copy of g.post.copies)
          expect(await openGroupCopy(g.post, copy, s)).toBeNull();
      }
    }
  });
});

describe("one acknowledgement per copy key", () => {
  it("a copy key acknowledges one creation: the same post signs again, another creation's is refused", async () => {
    const ceremony = await honestDkg();
    const seeds = await Promise.all(
      PHRASES.map((p) => SeedRoot.fromMnemonic(p)),
    );
    const keys = await Promise.all(seeds.map((s) => s.groupCopyKey(0n, null)));
    const doors = await doorKeysOf(seeds);
    const create = () =>
      createGroupPost({
        gpk: ceremony.keys[0].groupKey,
        threshold: T,
        transcriptDigest: ceremony.digest,
        memberCopyKeys: keys.map((k) => k.publicKey),
        pool: TEST_POOL,
        memberDoorKeys: doors.map((d) => d.doorKey),
      });
    const first = await create();
    const second = await create();
    const expect1 = {
      gpk: ceremony.keys[0].groupKey,
      transcriptDigest: ceremony.digest,
      threshold: ceremony.threshold,
      members: ceremony.members,
      copyKeySecret: keys[1].secret,
      pool: TEST_POOL,
      doorKey: doors[1].doorKey,
    };
    const record = new InMemoryGroupAckRecord();
    const ack = await acknowledgeGroupPost(first.post, AT, expect1, record);
    const again = await acknowledgeGroupPost(first.post, AT, expect1, record);
    const message = await groupAckMessage(
      await groupBindingMessage(first.post, AT),
      1,
    );
    expect(await schnorrVerify(keys[1].publicKey, ack, message)).toBe(true);
    expect(await schnorrVerify(keys[1].publicKey, again, message)).toBe(true);
    const refused = await acknowledgeGroupPost(
      second.post,
      AT,
      expect1,
      record,
    ).catch((e: unknown) => e);
    expect(refused).toBeInstanceOf(GroupError);
    expect((refused as GroupError).reason).toBe("ALREADY_ACKNOWLEDGED");
    // Another member's copy key, and the same member under its next index, are records of their own.
    const other = {
      ...expect1,
      copyKeySecret: keys[2].secret,
      doorKey: doors[2].doorKey,
    };
    await acknowledgeGroupPost(second.post, AT, other, record);
  });

  it("members that keep their ack records never post two acknowledged creations under one copy key", async () => {
    const ceremony = await honestDkg();
    const seeds = await Promise.all(
      PHRASES.map((p) => SeedRoot.fromMnemonic(p)),
    );
    const keys = await Promise.all(seeds.map((s) => s.groupCopyKey(0n, null)));
    const doors = await doorKeysOf(seeds);
    const records = keys.map(() => new InMemoryGroupAckRecord());
    const sign = async () => {
      const created = await createGroupPost({
        gpk: ceremony.keys[0].groupKey,
        threshold: T,
        transcriptDigest: ceremony.digest,
        memberCopyKeys: keys.map((k) => k.publicKey),
        pool: TEST_POOL,
        memberDoorKeys: doors.map((d) => d.doorKey),
      });
      return localSignGroupPost({
        dkg: ceremony,
        copyKeys: keys,
        doorKeys: doors,
        acks: records,
        post: created.post,
        threshold: T,
        signers: [1n, 2n],
        at: AT,
      });
    };
    const posted = await sign();
    const second = await sign().catch((e: unknown) => e);
    expect(second).toBeInstanceOf(GroupError);
    expect((second as GroupError).reason).toBe("ALREADY_ACKNOWLEDGED");
    const restored = await restoreGroups(seeds[1], [posted], AT);
    expect(restored.groups).toHaveLength(1);
    expect(restored.refused).toEqual([]);
  });
});

describe("group restore", () => {
  it("a member restores the group secret from seed plus chain alone", async () => {
    const g = await createGroup();
    const decoy = await createGroup();
    const logs = [boardLog(decoy.post, 3), boardLog(g.post, 7)];
    const posts = await readGroupPosts(
      {
        getLogs: async (f) =>
          logs.filter(
            (l) => l.blockNumber >= f.fromBlock && l.blockNumber <= f.toBlock,
          ),
      },
      {
        chainId: AT.chainId,
        board: logs[0].address,
        fromBlock: 0,
        toBlock: 9,
        maxBlockSpan: 4,
      },
    );
    expect(posts).toHaveLength(2);
    const fresh = await SeedRoot.fromMnemonic(PHRASES[1]);
    const restored = await restoreGroups(fresh, posts, AT);
    // The member acked both creations under copy key 0, so index 0 opens two acknowledged posts: refused.
    expect(restored.groups).toHaveLength(0);
    expect(restored.refused.map((r) => r.reason)).toEqual([
      "CONFLICTING_POSTS",
      "CONFLICTING_POSTS",
    ]);
    const only = await restoreGroups(fresh, [posts[1]], AT);
    expect(only.groups).toHaveLength(1);
    expect(only.groups[0].membership.secret).toBe(g.secret);
    expect(only.groups[0].copyIndex).toBe(0n);
    expect(only.nextCopyIndex).toBe(1n);
    expect(only.refused).toEqual([]);
  });

  it("finds a copy under a later index within the gap and none past it", async () => {
    const ceremony = await honestDkg();
    const seeds = await Promise.all(
      PHRASES.map((p) => SeedRoot.fromMnemonic(p)),
    );
    const withIndex = async (i: bigint) => {
      const keys = [
        await seeds[0].groupCopyKey(0n, null),
        await seeds[1].groupCopyKey(i, i - 1n),
        await seeds[2].groupCopyKey(0n, null),
      ];
      const doors = [
        await seeds[0].groupDoorKey(0n, AT.chainId, TEST_POOL, null),
        await seeds[1].groupDoorKey(i, AT.chainId, TEST_POOL, i - 1n),
        await seeds[2].groupDoorKey(0n, AT.chainId, TEST_POOL, null),
      ];
      const created = await createGroupPost({
        gpk: ceremony.keys[0].groupKey,
        threshold: T,
        transcriptDigest: ceremony.digest,
        memberCopyKeys: keys.map((k) => k.publicKey),
        pool: TEST_POOL,
        memberDoorKeys: doors.map((d) => d.doorKey),
      });
      return localSignGroupPost({
        dkg: ceremony,
        copyKeys: keys,
        doorKeys: doors,
        acks: keys.map(() => new InMemoryGroupAckRecord()),
        post: created.post,
        threshold: T,
        signers: [1n, 3n],
        at: AT,
      });
    };
    const atThree = await withIndex(3n);
    const restored = await restoreGroups(seeds[1], [atThree], AT);
    expect(restored.groups.map((r) => r.copyIndex)).toEqual([3n]);
    expect(restored.nextCopyIndex).toBe(4n);
  });

  it("a stranger's post sealed to a member's copy keys neither drops the member's group nor plants one", async () => {
    const g = await createGroup();
    const victim = await SeedRoot.fromMnemonic(PHRASES[2]);
    const stranger = async (copyKey: AffinePoint): Promise<GroupPost> => {
      const own = await runLocalGroupDkg([1n], 1, CONTEXT + 7n);
      const created = await createGroupPost({
        gpk: own.keys[0].groupKey,
        threshold: 1,
        transcriptDigest: own.digest,
        memberCopyKeys: [copyKey],
        pool: TEST_POOL,
        memberDoorKeys: [0xd00dn],
      });
      const acknowledged = {
        ...created.post,
        acks: await acksWithForgery(
          created.post,
          { ...own, keys: [...own.keys] },
          [newGroupSecret()],
          [0xd00dn],
        ),
      };
      const signature = await localFrostSign(own.keys, [1n], 1, () =>
        groupSigningMessage(acknowledged, AT),
      );
      return { ...acknowledged, signature };
    };
    const used = await stranger(
      (await victim.groupCopyKey(0n, null)).publicKey,
    );
    const burned = await stranger(
      (await victim.groupCopyKey(1n, 0n)).publicKey,
    );
    const restored = await restoreGroups(victim, [g.post, used, burned], AT);
    expect(restored.groups.map((r) => r.membership.secret)).toEqual([g.secret]);
    expect(restored.refused).toEqual([
      { copyIndex: 0n, post: 1, reason: "UNACKNOWLEDGED" },
      { copyIndex: 1n, post: 2, reason: "UNACKNOWLEDGED" },
    ]);
    expect(restored.nextCopyIndex).toBe(1n);
    await expect(
      acceptGroupPost(used, AT, {
        copyKeySecret: (await victim.groupCopyKey(0n, null)).secret,
      }),
    ).rejects.toMatchObject({ reason: "UNACKNOWLEDGED" });
  });

  it("anyone re-posting a genuine creation verbatim does not drop it from a member's restore", async () => {
    const g = await createGroup();
    const member = await SeedRoot.fromMnemonic(PHRASES[2]);
    const reposted = { ...g.post, acks: [...g.post.acks] };
    const restored = await restoreGroups(member, [g.post, reposted], AT);
    expect(restored.groups.map((r) => r.membership.secret)).toEqual([g.secret]);
    expect(restored.refused).toEqual([]);
    expect(restored.nextCopyIndex).toBe(1n);
  });

  it("a member restores the group secret from PSS alone, re-checked against the signed post", async () => {
    const g = await createGroup();
    const store = new MemoryGroupStore();
    const membership = await acceptGroupPost(g.post, AT, expectation(g, 1));
    await storeGroup(store, membership, 0n, AT);
    const restored = await restoreGroupsFromStore(store);
    expect(restored.refused).toEqual([]);
    expect(restored.groups[0].membership.secret).toBe(g.secret);
    expect(restored.groups[0].membership.viewing).toEqual(membership.viewing);
    store.rows[0] = { ...store.rows[0], secret: (g.secret + 1n) % FR_MODULUS };
    const bad = await restoreGroupsFromStore(store);
    expect(bad.groups).toEqual([]);
    expect(bad.refused.map((r) => r.reason)).toEqual(["SECRET_MISMATCH"]);
  });

  it("a sealed copy hides the secret from anyone without the copy key", async () => {
    const g = await createGroup();
    for (const c of g.post.copies) expect(c.sealed).not.toBe(g.secret);
    expect(new Set(g.post.copies.map((c) => c.ephX)).size).toBe(3);
    expect(new Fr(g.post.secretCommit).toBigInt()).not.toBe(g.secret);
  });
});

describe("group spends and removal", () => {
  const SPEND_AT = { chainId: AT.chainId, d: 0n, account: null };
  const M = 0x5e7d_1234n;

  it("any 2 of 3 sign a spend that verifies under the group address's authority; one member alone cannot", async () => {
    const g = await createGroup();
    const { viewing } = await acceptGroupPost(g.post, AT, expectation(g, 0));
    const key = await groupSpendKey(viewing, groupDoorOf(g.post), SPEND_AT);
    expect(key.authority).not.toEqual(g.post.gpk);
    for (const signers of [
      [1n, 2n],
      [1n, 3n],
      [2n, 3n],
    ]) {
      const sig = await localGroupSpendSign(
        g.ceremony.keys,
        signers,
        T,
        key,
        M,
      );
      if (sig === null) continue;
      expect(await schnorrVerify(key.authority, sig, M)).toBe(true);
      expect(await schnorrVerify(key.authority, sig, M + 1n)).toBe(false);
    }
    await expect(
      localGroupSpendSign(g.ceremony.keys, [2n], 1, key, M),
    ).rejects.toMatchObject({ reason: "BAD_SIGNATURE" });
    const untweaked = await localFrostSign(
      g.ceremony.keys,
      [1n, 2n],
      T,
      async () => encodeGrumpkinMessage(M),
    );
    await expect(groupSpendSignature(key, M, untweaked)).rejects.toMatchObject({
      reason: "BAD_SIGNATURE",
    });
  });

  it("refuses an account address, a malformed aggregate and a message outside Fr", async () => {
    const g = await createGroup();
    const { viewing } = await acceptGroupPost(g.post, AT, expectation(g, 0));
    await expect(
      groupSpendKey(viewing, groupDoorOf(g.post), {
        ...SPEND_AT,
        account: { accountId: 7n },
      }),
    ).rejects.toMatchObject({ reason: "MALFORMED" });
    const key = await groupSpendKey(viewing, groupDoorOf(g.post), SPEND_AT);
    await expect(
      groupSpendSignature(key, M, { R: { x: 1n, y: 1n }, z: 1n }),
    ).rejects.toMatchObject({ reason: "MALFORMED" });
    await expect(
      localGroupSpendSign(g.ceremony.keys, [1n, 2n], T, key, FR_MODULUS),
    ).rejects.toMatchObject({ reason: "MALFORMED" });
  });

  it("after a removal the removed member derives nothing new; the members who stay restore both groups", async () => {
    const g = await createGroup();
    const old = await acceptGroupPost(g.post, AT, expectation(g, 2));
    const stayKeys = await Promise.all(
      g.seeds.slice(0, 2).map((s) => s.groupCopyKey(1n, 0n)),
    );
    const next = await runLocalGroupCreation({
      copyKeys: stayKeys,
      doorKeys: await doorKeysOf(g.seeds.slice(0, 2), 1n),
      threshold: 2,
      signers: [1n, 2n],
      at: AT,
      context: CONTEXT + 1n,
    });
    expect(next.post.gpk).not.toEqual(g.post.gpk);
    expect(next.secret).not.toBe(g.secret);

    const removed = g.seeds[2];
    for (const i of [0n, 1n, 2n]) {
      const k = await removed.groupCopyKey(i, i === 0n ? null : i - 1n);
      await expect(
        acceptGroupPost(next.post, AT, { copyKeySecret: k.secret }),
      ).rejects.toMatchObject({ reason: "NOT_A_MEMBER" });
    }
    const removedRestore = await restoreGroups(
      removed,
      [g.post, next.post],
      AT,
    );
    expect(removedRestore.groups.map((r) => r.membership.post.gpk)).toEqual([
      g.post.gpk,
    ]);

    const stay = await acceptGroupPost(next.post, AT, {
      copyKeySecret: stayKeys[0].secret,
    });
    for (const field of ["nk", "v", "dk", "int", "ovk"] as const)
      expect(stay.viewing[field]).not.toBe(old.viewing[field]);
    const newKey = await groupSpendKey(
      stay.viewing,
      groupDoorOf(next.post),
      SPEND_AT,
    );
    const oldKey = await groupSpendKey(
      old.viewing,
      groupDoorOf(g.post),
      SPEND_AT,
    );
    expect(newKey.owner).not.toBe(oldKey.owner);
    expect(newKey.nk).not.toBe(oldKey.nk);
    await expect(
      localGroupSpendSign(g.ceremony.keys, [1n, 3n], T, newKey, M),
    ).rejects.toMatchObject({ reason: "BAD_SIGNATURE" });
    const fresh = await localGroupSpendSign(next.keys, [1n, 2n], 2, newKey, M);
    if (fresh !== null)
      expect(await schnorrVerify(newKey.authority, fresh, M)).toBe(true);

    const stayed = await restoreGroups(g.seeds[0], [g.post, next.post], AT);
    expect(stayed.refused).toEqual([]);
    expect(stayed.groups.map((r) => r.membership.secret)).toEqual([
      g.secret,
      next.secret,
    ]);
    expect(stayed.nextCopyIndex).toBe(2n);
  });
});

describe("group notes restored from seed plus chain", () => {
  it("a member gets back a payment to the group, the group's change and the removal sweep into the new group", async () => {
    const g = await createGroup();
    const old = await acceptGroupPost(g.post, AT, expectation(g, 0));
    const stayKeys = await Promise.all(
      g.seeds.slice(0, 2).map((s) => s.groupCopyKey(1n, 0n)),
    );
    const next = await runLocalGroupCreation({
      copyKeys: stayKeys,
      doorKeys: await doorKeysOf(g.seeds.slice(0, 2), 1n),
      threshold: 2,
      signers: [1n, 2n],
      at: AT,
      context: CONTEXT + 1n,
    });
    const stay = await acceptGroupPost(next.post, AT, {
      copyKeySecret: stayKeys[0].secret,
    });

    const asset = 0xa11cen + AT.chainId * (1n << 160n);
    const pool = await SimulatedPool.create(AT.chainId, 0xc0ffeen);
    const payer = await LiveWallet.of(
      await (
        await SeedRoot.fromMnemonic(
          "letter advice cage absurd amount doctor acoustic avoid letter advice cage above",
        )
      ).account(0n, null),
    );
    const oldGroup = await LiveWallet.viewing(old.viewing);
    const newGroup = await LiveWallet.viewing(stay.viewing);
    const oldAt = await groupAddress(
      old.viewing,
      groupDoorOf(g.post),
      AT.chainId,
      0n,
    );
    const newAt = await groupAddress(
      stay.viewing,
      groupDoorOf(next.post),
      AT.chainId,
      0n,
    );
    const payerAt = await deriveAddress(
      payer.gen,
      payer.spending.recovery(TEST_POOL),
      AT.chainId,
      0n,
    );
    const funds = await pool.deposit(payer, payerAt, 0n, 1_000n, asset);
    const paid = await pool.transfer(
      payer,
      funds,
      { wallet: oldGroup, to: oldAt },
      600n,
      [7n, 8n],
    );
    const intoGroup = oldGroup.noteAt(paid.payment);
    const back = await pool.transfer(
      oldGroup,
      intoGroup,
      { wallet: payer, to: payerAt },
      100n,
      [0n, 0n],
    );
    const sweep = await pool.transfer(
      oldGroup,
      back.change,
      { wallet: newGroup, to: newAt },
      500n,
      [0n, 0n],
    );
    const history = pool.history();

    for (const member of [g.seeds[0], g.seeds[1]]) {
      const restored = await restoreGroupNotes(
        member,
        [g.post, next.post],
        AT,
        history,
      );
      expect(restored.refused).toEqual([]);
      expect(restored.groups.map((r) => r.copyIndex)).toEqual([0n, 1n]);
      expect(restored.groups.map((r) => r.notes.account)).toEqual([0n, 1n]);
      const [was, now] = restored.groups.map((r) => r.notes);
      expect(was.heldApart).toEqual([]);
      expect(now.heldApart).toEqual([]);
      expect(
        was.notes.map((n) => [n.leafIndex, n.origin, n.note.value, n.spentIn]),
      ).toEqual([
        [paid.payment, "received", 600n, back.change.mintedIn],
        [back.change.leafIndex, "change", 500n, sweep.change.mintedIn],
        [sweep.change.leafIndex, "change", 0n, null],
      ]);
      expect(was.sent.map((x) => [x.leafIndex, x.payeeViewX])).toEqual([
        [back.payment, payerAt.address.viewX],
        [sweep.payment, newAt.address.viewX],
      ]);
      expect(
        now.notes.map((n) => [n.leafIndex, n.origin, n.note.value]),
      ).toEqual([[sweep.payment, "received", 500n]]);
      expect(now.notes[0].note).toEqual(newGroup.noteAt(sweep.payment).note);
    }

    const removed = await restoreGroupNotes(
      g.seeds[2],
      [g.post, next.post],
      AT,
      history,
    );
    expect(removed.groups).toHaveLength(1);
    expect(removed.groups[0].notes.notes.map((n) => n.leafIndex)).not.toContain(
      sweep.payment,
    );
  });

  it("a group spend built outside the output rule restores as the spent input plus every output held apart, none counted", async () => {
    const g = await createGroup();
    const opened = await acceptGroupPost(g.post, AT, expectation(g, 0));
    const asset = 0xa11cen + AT.chainId * (1n << 160n);
    const pool = await SimulatedPool.create(AT.chainId, 0xc0ffeen);
    const payer = await LiveWallet.of(
      await (
        await SeedRoot.fromMnemonic(
          "letter advice cage absurd amount doctor acoustic avoid letter advice cage above",
        )
      ).account(0n, null),
    );
    const group = await LiveWallet.viewing(opened.viewing);
    const groupAt = await groupAddress(
      opened.viewing,
      groupDoorOf(g.post),
      AT.chainId,
      0n,
    );
    const payerAt = await deriveAddress(
      payer.gen,
      payer.spending.recovery(TEST_POOL),
      AT.chainId,
      0n,
    );
    const funds = await pool.deposit(payer, payerAt, 0n, 1_000n, asset);
    const paid = await pool.transfer(
      payer,
      funds,
      { wallet: group, to: groupAt },
      600n,
      [7n, 8n],
    );
    const spend = await pool.transferWithEphemerals(
      group,
      group.noteAt(paid.payment),
      payerAt,
      100n,
      [0x5e1n, 0x5e2n],
      payer.fvk,
    );

    const restored = await restoreGroupNotes(
      g.seeds[0],
      [g.post],
      AT,
      pool.history(),
    );
    const [notes] = restored.groups.map((r) => r.notes);
    expect(
      notes.notes.map((n) => [n.leafIndex, n.note.value, n.spentIn]),
    ).toEqual([[paid.payment, 600n, spend.action]]);
    expect(notes.sent).toEqual([]);
    expect(notes.heldApart.map((h) => [h.leafIndex, h.reason])).toEqual([
      [spend.payment, "DOES_NOT_OPEN"],
      [spend.change, "DOES_NOT_OPEN"],
    ]);
  });
});

describe("the group's hash door in its creation", () => {
  const SPEND_AT = { chainId: AT.chainId, d: 0n, account: null };
  const OTHER_POOL = "0xe7f1725E7734CE288F8367e1Bb143E90bb3F0512";

  it("a member refuses a post that swaps its door key or names another pool, and no honest signer signs it", async () => {
    const swapped = await createGroup(async (post) => ({
      ...post,
      doorKeys: [post.doorKeys[0], 0xbadn, post.doorKeys[2]],
    }));
    await expect(
      acceptGroupPost(swapped.post, AT, expectation(swapped, 1)),
    ).rejects.toMatchObject({ reason: "DOOR_MISMATCH" });
    for (const m of [0, 2])
      await expect(
        messageAfterCopyCheck(swapped.post, AT, signerExpectation(swapped, m)),
      ).rejects.toMatchObject({ reason: "DOOR_MISMATCH" });
    const moved = await createGroup(async (post) => ({
      ...post,
      pool: OTHER_POOL,
    }));
    for (const m of [0, 1, 2])
      await expect(
        acceptGroupPost(moved.post, AT, expectation(moved, m)),
      ).rejects.toMatchObject({ reason: "DOOR_MISMATCH" });
  });

  it("every member and every signer refuses a door quorum other than the t and n of its DKG run, so the creator alone cannot set it", async () => {
    const g = await createGroup();
    const copyKeys = await Promise.all(
      g.seeds.map((s) => s.groupCopyKey(0n, null)),
    );
    for (const threshold of [1, 3]) {
      const { post } = await createGroupPost({
        gpk: g.ceremony.keys[0].groupKey,
        threshold,
        transcriptDigest: g.ceremony.digest,
        memberCopyKeys: g.copyPublic,
        pool: TEST_POOL,
        memberDoorKeys: g.doors.map((d) => d.doorKey),
      });
      for (const m of [0, 1, 2]) {
        await expect(
          acknowledgeGroupPost(
            post,
            AT,
            expectation(g, m),
            new InMemoryGroupAckRecord(),
          ),
        ).rejects.toMatchObject({ reason: "QUORUM_MISMATCH" });
        await expect(
          messageAfterCopyCheck(
            { ...post, acks: [] },
            AT,
            signerExpectation(g, m),
          ),
        ).rejects.toMatchObject({ reason: "QUORUM_MISMATCH" });
      }
      await expect(
        localSignGroupPost({
          dkg: g.ceremony,
          copyKeys,
          doorKeys: g.doors,
          acks: copyKeys.map(() => new InMemoryGroupAckRecord()),
          post,
          threshold: T,
          signers: [1n, 2n],
          at: AT,
        }),
      ).rejects.toMatchObject({ reason: "QUORUM_MISMATCH" });
    }
    for (const view of [{ threshold: 1 }, { threshold: 3 }, { members: 4 }])
      await expect(
        acceptGroupPost(g.post, AT, { ...expectation(g, 0), ...view }),
      ).rejects.toMatchObject({ reason: "QUORUM_MISMATCH" });
    expect((await acceptGroupPost(g.post, AT, expectation(g, 0))).copy).toBe(0);
  });

  it("one door key at two positions is refused by the creator, every member, every signer and the restore", async () => {
    const g = await createGroup();
    const [k0, , k2] = g.doors.map((d) => d.doorKey);
    const repeatedKeys = [k0, k0, k2];
    await expect(
      createGroupPost({
        gpk: g.ceremony.keys[0].groupKey,
        threshold: T,
        transcriptDigest: g.ceremony.digest,
        memberCopyKeys: g.copyPublic,
        pool: TEST_POOL,
        memberDoorKeys: repeatedKeys,
      }),
    ).rejects.toMatchObject({ reason: "MALFORMED" });
    const repeated: GroupPost = { ...g.post, doorKeys: repeatedKeys };
    for (const m of [0, 1, 2]) {
      await expect(
        acknowledgeGroupPost(
          repeated,
          AT,
          { ...expectation(g, m), doorKey: repeatedKeys[m] },
          new InMemoryGroupAckRecord(),
        ),
      ).rejects.toMatchObject({ reason: "MALFORMED" });
      await expect(
        messageAfterCopyCheck(repeated, AT, {
          ...signerExpectation(g, m),
          doorKey: repeatedKeys[m],
          memberDoorKeys: repeatedKeys,
        }),
      ).rejects.toMatchObject({ reason: "MALFORMED" });
    }
    for (const seed of g.seeds) {
      const restored = await restoreGroups(seed, [repeated], AT);
      expect(restored.groups).toEqual([]);
      expect(restored.refused.map((r) => r.reason)).toEqual(["MALFORMED"]);
    }
  });

  it("the binding covers the pool and every door key, so a post with either changed loses the group's signature", async () => {
    const g = await createGroup();
    const binding = await groupBindingMessage(g.post, AT);
    const keys = [...g.post.doorKeys];
    keys[2] = keys[2] + 1n;
    for (const changed of [
      { ...g.post, doorKeys: keys },
      { ...g.post, pool: OTHER_POOL },
    ]) {
      expect(await groupBindingMessage(changed, AT)).not.toBe(binding);
      await expect(
        acceptGroupPost(changed, AT, { copyKeySecret: g.copySecrets[0] }),
      ).rejects.toMatchObject({ reason: "BAD_SIGNATURE" });
    }
  });

  it("a seed-plus-chain restore refuses a post whose door key at the member's copy is not the seed's own", async () => {
    const g = await createGroup();
    const unsigned: UnsignedGroupPost = {
      ...g.post,
      doorKeys: [g.post.doorKeys[0], 0xbadn, g.post.doorKeys[2]],
    };
    const acks = [];
    for (const m of [0, 1, 2])
      acks.push(
        await acknowledgeGroupPost(
          unsigned,
          AT,
          { ...expectation(g, m), doorKey: unsigned.doorKeys[m] },
          new InMemoryGroupAckRecord(),
        ),
      );
    const acknowledged = { ...unsigned, acks };
    const post: GroupPost = {
      ...acknowledged,
      signature: await frostSign(g.ceremony.keys, [1n, 2n], () =>
        groupSigningMessage(acknowledged, AT),
      ),
    };
    const restored = await restoreGroups(g.seeds[1], [post], AT);
    expect(restored.groups).toEqual([]);
    expect(restored.refused).toEqual([
      { copyIndex: 0n, post: 0, reason: "DOOR_MISMATCH" },
    ]);
    expect((await restoreGroups(g.seeds[0], [post], AT)).groups).toHaveLength(
      1,
    );
  });

  it("a group's owners commit to its door, and a restore on another pool leaves the group out", async () => {
    const g = await createGroup();
    const { viewing } = await acceptGroupPost(g.post, AT, expectation(g, 0));
    const door = groupDoorOf(g.post);
    const owner = (await groupSpendKey(viewing, door, SPEND_AT)).owner;
    // The pool reaches the owner through the members' door keys, which each member derives per pool.
    const elsewhereKeys = (
      await Promise.all(
        g.seeds.map((s) => s.groupDoorKey(0n, AT.chainId, OTHER_POOL, null)),
      )
    ).map((d) => d.doorKey);
    for (const other of [
      { ...door, threshold: 1 },
      { ...door, doorKeys: [...door.doorKeys].reverse() },
      { ...door, pool: OTHER_POOL, doorKeys: elsewhereKeys },
    ])
      expect((await groupSpendKey(viewing, other, SPEND_AT)).owner).not.toBe(
        owner,
      );
    const pool = await SimulatedPool.create(AT.chainId, 0xc0ffeen);
    const history = pool.history();
    expect(history.pool).toBe(TEST_POOL);
    const here = await restoreGroupNotes(g.seeds[0], [g.post], AT, history);
    expect(here.groups).toHaveLength(1);
    const elsewhere = await restoreGroupNotes(g.seeds[0], [g.post], AT, {
      ...history,
      pool: OTHER_POOL,
    });
    expect(elsewhere.groups).toEqual([]);
  });
});
