import { describe, it, expect } from "vitest";
import { keccak256, toUtf8Bytes } from "ethers";
import {
  FR_MODULUS,
  GRUMPKIN_ORDER,
  TAG,
  TAG_LABELS,
  accountNullifierScalar,
  accountOwner,
  authorityWord,
  recoveryWord,
  add,
  addressHandle,
  fixedBase,
  NoteFormatError,
} from "../note/index.js";
import {
  EMPTY_ROOT,
  KS_DEPTH,
  KeystoreInputError,
  KeystoreOp,
  KeystoreTransitionError,
  KeystoreTree,
  ROTATION_DELAY,
  accountId,
  actionMessage,
  authorisedCommit,
  keyCommit,
  leafHash,
  liveSpendCommit,
  nextLeaf,
  recoveryCommit,
  registrationLeaf,
  rootFromPath,
  signKeystoreAction,
  verifyKeystoreSignature,
  type KeystoreLeaf,
  type KeystoreLeafEvent,
} from "../keystore/index.js";

const P = FR_MODULUS;
const Q = GRUMPKIN_ORDER;

// Golden vector shared with Noir keystore_register and keystore_rotate tests.nr and evm note-lib.test.ts. Keys are
// k * G for small k: spend key 2, next 3, guardian 5, fresh 1.
const KAT = {
  chainId: 31337n,
  slot: 777n,
  accSecret: 0x0a11ce5ec2e7n,
  now: 1_795_000_000n,
  account: 0x21b9c44680b6eb7fa9bd25aeafc5636ad23a0ee6173258a93a8581e0b15c0800n,
  ownerCommit:
    0x1a6831f03ec9cc96834ec1f3e8871b5912487c97acaaa7254c4be3343f660b7en,
  recoveryCommit:
    0x211ee7eeaf15d3d146fb9f766685c6bc0e1162cf91bba78380acfcff5a0bcc11n,
  nextCommit:
    0x22b2f922731b03c283d3fa0dc3b748650b6213fd1a70560be7d8e51f9138e32bn,
  freshCommit:
    0x0c100fa2f637bb6af76fe5885bd35f791597a5def43e36fb7e9750f169cf4779n,
  rootRegistered:
    0x0413f75f596aa8e0794d90fb8342c085b75132569bf0fc4af3c35598d36a880dn,
  rootScheduled:
    0x2981e7a9ccf9e2b2fdf1c345823b57f9acc2dc311d9b97123ec42e2a301a76cen,
  rootRecovered:
    0x096cf99671a73673aedffb0ebbbc76793db90744ea99fce6b99966386d2a8bcdn,
  rootCancelled:
    0x23b16605dc1154df27d0e8e00bdd20edfb0986bd9f4ab6cd8784c7803d8e5163n,
  leafRegistered:
    0x277a98efba272d91abc4fea100bce63c9202026916820f700728aa57ef41e90fn,
  leafScheduled:
    0x1c9e295d8942f1ba06c8f4a0e34499acc36155ab80ed56b5f37c3df40f37c569n,
  leafRecovered:
    0x086c3a9bbce5c01c6ba1b4152acdae47b4ab3dfbd05c8dc2cd2c155753c141d1n,
  leafCancelled:
    0x1e7aa70b03d1e14ef822e6e3a9e7e117179f195a6bc3196d8956989b12074322n,
  recoveryEta: 1_795_172_860n,
  msgSchedule:
    0x0c53e2688f38e10ec5a20ae34b274b3d4e95fba802546fd17525fce08f630a7bn,
  // fixtures::sign(2, msgSchedule, 0x1234567) in Noir.
  sigSchedule: {
    r: {
      x: 0x018e8c4570ca96d7f6da120d441dd6f76886e7c981ee5f0e8afac37cbedd4af3n,
      y: 0x0eddda774026e91fa1d3e0e6f154bef3beba1330490c588fb640ebff60690bd6n,
    },
    z: 0x11c17c2aa745098a38f16e46871ed2d7f0125d4f15fa3b461403c0695043289dn,
  },
  // The circuit fixtures' account address: blind 0x0b11d, address nullifier scalar 42.
  handle: 0x11b602deb9dc0447a72666ea32c80cbaa1f502aa581b7e318c75cbde95984267n,
  addressNkX:
    0x1043dd984b697ba6c4861b6e33bd8bad627385a2598c7f669879663d8b521addn,
  accountOwner:
    0x24cc0676b03f534315144c53a24d5fd82cc9e5ea8f505266032b47c4c876a6d2n,
};

const tagOf = (label: string): bigint =>
  BigInt(keccak256(toUtf8Bytes(label)).slice(0, 18));

async function keys() {
  return {
    owner: await fixedBase(2n),
    next: await fixedBase(3n),
    guardian: await fixedBase(5n),
    fresh: await fixedBase(1n),
  };
}

async function registered(): Promise<KeystoreLeaf> {
  const k = await keys();
  return registrationLeaf({
    slot: KAT.slot,
    accSecret: KAT.accSecret,
    spendKey: k.owner,
    recoveryKey: k.guardian,
  });
}

describe("keystore tags", () => {
  it("are the top 8 bytes of keccak256 of their labels, with no version word", () => {
    for (const name of [
      "KS_ACCOUNT",
      "KS_KEY",
      "KS_RECOVERY",
      "KS_LEAF",
      "MSG_KEYSTORE",
      "HANDLE",
      "OWNER_ACCOUNT",
    ] as const) {
      expect(TAG[name]).toBe(tagOf(TAG_LABELS[name]));
      expect(TAG_LABELS[name]).not.toMatch(/\.v[0-9]/);
    }
  });
});

describe("keystore tree (parity with Noir sparse_root)", () => {
  it("starts at the pinned empty root", async () => {
    expect((await KeystoreTree.create()).root()).toBe(EMPTY_ROOT);
  });

  it("matches the Noir sparse_root golden vector", async () => {
    const empty = await KeystoreTree.create();
    expect(await rootFromPath(0x1234n, 5n, empty.path(5n))).toBe(
      0x25f3e27a6fc6c312af9488f20acc39b365f7d29500583c35929ff160dbe24372n,
    );
  });

  it("serves a path that folds to the root for every written slot", async () => {
    const tree = await KeystoreTree.create();
    const slots = [0n, 1n, 2n, 777n, 776n, (1n << 20n) - 1n, 524_288n];
    for (const [i, s] of slots.entries()) await tree.set(s, BigInt(1000 + i));
    for (const s of [...slots, 3n, 12_345n]) {
      expect(await rootFromPath(tree.leaf(s), s, tree.path(s))).toBe(
        tree.root(),
      );
    }
  });

  async function emitted(
    writes: readonly [bigint, bigint][],
  ): Promise<KeystoreLeafEvent[]> {
    const chain = await KeystoreTree.create();
    const out: KeystoreLeafEvent[] = [];
    for (const [slot, leaf] of writes)
      out.push({ slot, leaf, newRoot: await chain.set(slot, leaf) });
    return out;
  }

  it("rebuilds from events, a later event replacing the slot's leaf", async () => {
    const events = await emitted([
      [9n, 11n],
      [10n, 12n],
      [9n, 13n],
    ]);
    const direct = await KeystoreTree.create();
    await direct.set(10n, 12n);
    await direct.set(9n, 13n);
    const replayed = await KeystoreTree.fromEvents(events, direct.root());
    expect(replayed.root()).toBe(direct.root());
    expect(replayed.leaf(9n)).toBe(13n);
  });

  it("refuses an event list that drops, reorders or misses events", async () => {
    const events = await emitted([
      [9n, 11n],
      [10n, 12n],
      [9n, 13n],
    ]);
    const current = events[2].newRoot;
    await expect(
      KeystoreTree.fromEvents([events[0], events[2]], current),
    ).rejects.toThrow(/event 1 \(slot 9\) emitted root/);
    await expect(
      KeystoreTree.fromEvents([events[1], events[0], events[2]], current),
    ).rejects.toThrow(/event 0 \(slot 10\) emitted root/);
    await expect(
      KeystoreTree.fromEvents(events.slice(0, 2), current),
    ).rejects.toThrow(/events are missing/);
    await expect(KeystoreTree.fromEvents([], current)).rejects.toThrow(
      KeystoreInputError,
    );
  });

  it("rejects a slot outside the tree and a short path", async () => {
    const tree = await KeystoreTree.create();
    expect(() => tree.path(1n << BigInt(KS_DEPTH))).toThrow(KeystoreInputError);
    await expect(tree.set(-1n, 1n)).rejects.toThrow(KeystoreInputError);
    await expect(rootFromPath(1n, 1n, [0n])).rejects.toThrow(
      KeystoreInputError,
    );
  });
});

describe("keystore KAT (shared with Noir and Solidity)", () => {
  it("registration leaf, root and commitments", async () => {
    const leaf = await registered();
    expect(leaf.accountId).toBe(KAT.account);
    expect(leaf.spendCommit).toBe(KAT.ownerCommit);
    expect(leaf.recoveryCommit).toBe(KAT.recoveryCommit);
    expect(await leafHash(leaf)).toBe(KAT.leafRegistered);
    const tree = await KeystoreTree.create();
    expect(await tree.set(KAT.slot, KAT.leafRegistered)).toBe(
      KAT.rootRegistered,
    );
  });

  it("SCHEDULE, RECOVER, then CANCEL: leaves, roots and the signed message", async () => {
    const k = await keys();
    const reg = await registered();
    const nextC = await keyCommit(reg.accountId, k.next);
    expect(nextC).toBe(KAT.nextCommit);
    const sch = nextLeaf(KeystoreOp.Schedule, reg, KAT.now, nextC);
    expect(sch.pendingEta).toBe(KAT.now + ROTATION_DELAY);
    expect(await leafHash(sch)).toBe(KAT.leafScheduled);
    const m1 = await actionMessage({
      chainId: KAT.chainId,
      op: KeystoreOp.Schedule,
      slot: KAT.slot,
      oldLeaf: KAT.leafRegistered,
      newLeaf: KAT.leafScheduled,
    });
    expect(m1).toBe(KAT.msgSchedule);
    expect(await verifyKeystoreSignature(k.owner, m1, KAT.sigSchedule)).toBe(
      true,
    );
    expect(await verifyKeystoreSignature(k.next, m1, KAT.sigSchedule)).toBe(
      false,
    );

    const freshC = await keyCommit(reg.accountId, k.fresh);
    expect(freshC).toBe(KAT.freshCommit);
    const rec = nextLeaf(KeystoreOp.Recover, sch, KAT.now + 60n, freshC);
    expect(rec).toEqual({
      ...sch,
      version: 3n,
      pendingCommit: freshC,
      pendingEta: KAT.recoveryEta,
    });
    expect(await leafHash(rec)).toBe(KAT.leafRecovered);

    const can = nextLeaf(KeystoreOp.Cancel, rec, KAT.now + 120n, 0n);
    expect(can).toEqual({ ...reg, version: 4n });
    expect(await leafHash(can)).toBe(KAT.leafCancelled);

    const tree = await KeystoreTree.create();
    await tree.set(KAT.slot, KAT.leafRegistered);
    expect(await tree.set(KAT.slot, KAT.leafScheduled)).toBe(KAT.rootScheduled);
    expect(await tree.set(KAT.slot, KAT.leafRecovered)).toBe(KAT.rootRecovered);
    expect(await tree.set(KAT.slot, KAT.leafCancelled)).toBe(KAT.rootCancelled);
  });

  it("separates key from recovery commitments and binds the account to its slot", async () => {
    const k = await keys();
    const acc = await accountId(KAT.slot, KAT.accSecret);
    expect(await recoveryCommit(acc, k.guardian)).not.toBe(
      await keyCommit(acc, k.guardian),
    );
    expect(await accountId(KAT.slot + 1n, KAT.accSecret)).not.toBe(acc);
  });
});

describe("keystore mutation rules (mirror of the rotate circuit)", () => {
  const leaf = (over: Partial<KeystoreLeaf>): KeystoreLeaf => ({
    accountId: KAT.account,
    version: 2n,
    spendCommit: KAT.ownerCommit,
    recoveryCommit: KAT.recoveryCommit,
    pendingCommit: 0n,
    pendingEta: 0n,
    ...over,
  });

  it("the scheduled key is live from its eta, the stored key before it", () => {
    const l = leaf({ pendingCommit: KAT.nextCommit, pendingEta: 100n });
    expect(liveSpendCommit(l, 99n)).toBe(KAT.ownerCommit);
    expect(liveSpendCommit(l, 100n)).toBe(KAT.nextCommit);
  });

  it("SCHEDULE folds a live scheduled key in before scheduling the next", () => {
    const l = leaf({ pendingCommit: KAT.nextCommit, pendingEta: 100n });
    const out = nextLeaf(KeystoreOp.Schedule, l, 100n, KAT.freshCommit);
    expect(out.spendCommit).toBe(KAT.nextCommit);
    expect(out.pendingCommit).toBe(KAT.freshCommit);
    expect(out.version).toBe(3n);
  });

  it("RECOVER waits the delay like SCHEDULE, folding in a live scheduled key", () => {
    const l = leaf({ pendingCommit: KAT.nextCommit, pendingEta: 100n });
    const early = nextLeaf(KeystoreOp.Recover, l, 50n, KAT.freshCommit);
    expect(early.spendCommit).toBe(KAT.ownerCommit);
    expect(early.pendingCommit).toBe(KAT.freshCommit);
    expect(early.pendingEta).toBe(50n + ROTATION_DELAY);
    const late = nextLeaf(KeystoreOp.Recover, l, 100n, KAT.freshCommit);
    expect(late.spendCommit).toBe(KAT.nextCommit);
    expect(liveSpendCommit(early, 50n + ROTATION_DELAY - 1n)).toBe(
      KAT.ownerCommit,
    );
    expect(liveSpendCommit(early, 50n + ROTATION_DELAY)).toBe(KAT.freshCommit);
  });

  it("CANCEL is signed by the live spend key, RECOVER and SET_RECOVERY by the recovery key", () => {
    const l = leaf({ pendingCommit: KAT.freshCommit, pendingEta: 100n });
    expect(authorisedCommit(KeystoreOp.Cancel, l, 99n)).toBe(KAT.ownerCommit);
    expect(authorisedCommit(KeystoreOp.Cancel, l, 100n)).toBe(KAT.freshCommit);
    expect(authorisedCommit(KeystoreOp.Recover, l, 99n)).toBe(
      KAT.recoveryCommit,
    );
    expect(authorisedCommit(KeystoreOp.SetRecovery, l, 99n)).toBe(
      KAT.recoveryCommit,
    );
    const noRecovery = leaf({ ...l, recoveryCommit: 0n });
    expect(nextLeaf(KeystoreOp.Cancel, noRecovery, 99n, 0n).pendingCommit).toBe(
      0n,
    );
  });

  it("SET_RECOVERY keeps the schedule and the keys", () => {
    const l = leaf({ pendingCommit: KAT.nextCommit, pendingEta: 100n });
    const out = nextLeaf(KeystoreOp.SetRecovery, l, 50n, 0n);
    expect(out).toEqual({ ...l, version: 3n, recoveryCommit: 0n });
  });

  it("rejects what the circuit rejects, with its reason", () => {
    const cases: [KeystoreOp, KeystoreLeaf, bigint, bigint, string][] = [
      [
        KeystoreOp.Recover,
        leaf({ recoveryCommit: 0n }),
        1n,
        KAT.freshCommit,
        "account has no recovery key",
      ],
      [
        KeystoreOp.Schedule,
        leaf({}),
        1n,
        0n,
        "scheduled key commitment must be non-zero",
      ],
      [
        KeystoreOp.Recover,
        leaf({}),
        1n,
        0n,
        "scheduled key commitment must be non-zero",
      ],
      [KeystoreOp.Cancel, leaf({}), 1n, 0n, "no scheduled key to cancel"],
      [
        KeystoreOp.Cancel,
        leaf({ pendingCommit: KAT.nextCommit, pendingEta: 10n }),
        10n,
        0n,
        "scheduled key already live",
      ],
    ];
    for (const [op, l, now, c, reason] of cases) {
      expect(() => nextLeaf(op, l, now, c)).toThrow(KeystoreTransitionError);
      expect(() => nextLeaf(op, l, now, c)).toThrow(reason);
    }
    expect(() =>
      nextLeaf(4 as KeystoreOp, leaf({}), 1n, KAT.freshCommit),
    ).toThrow("unknown keystore op");
  });

  it("rejects out-of-range inputs before proving", async () => {
    await expect(accountId(1n << 20n, 1n)).rejects.toThrow(KeystoreInputError);
    await expect(accountId(1n, P)).rejects.toThrow(KeystoreInputError);
    expect(() =>
      nextLeaf(KeystoreOp.Schedule, leaf({}), 1n << 64n, KAT.freshCommit),
    ).toThrow(KeystoreInputError);
    const pending = leaf({
      pendingCommit: KAT.nextCommit,
      pendingEta: 1n << 63n,
    });
    expect(() => nextLeaf(KeystoreOp.Cancel, pending, 1n << 64n, 0n)).toThrow(
      "keystore now:",
    );
    expect(() =>
      nextLeaf(
        KeystoreOp.Schedule,
        leaf({}),
        (1n << 64n) - 1n,
        KAT.freshCommit,
      ),
    ).toThrow("keystore pendingEta:");
  });
});

describe("keystore signer", () => {
  it("signs a message the in-circuit verifier equation accepts, with a fresh nonce each time", async () => {
    const k = await keys();
    const m = KAT.msgSchedule;
    const a = await signKeystoreAction(5n, m);
    const b = await signKeystoreAction(5n, m);
    expect(await verifyKeystoreSignature(k.guardian, m, a)).toBe(true);
    expect(a.r).not.toEqual(b.r);
    expect(await verifyKeystoreSignature(k.guardian, m + 1n, a)).toBe(false);
    expect(await verifyKeystoreSignature(k.owner, m, a)).toBe(false);
    expect(
      await verifyKeystoreSignature(k.guardian, m, { r: a.r, z: a.z + 1n }),
    ).toBe(false);
  });

  it("refuses a signing key outside [1, p)", async () => {
    await expect(signKeystoreAction(0n, 1n)).rejects.toThrow(
      KeystoreInputError,
    );
    await expect(signKeystoreAction(P, 1n)).rejects.toThrow(KeystoreInputError);
  });
});

describe("account owners and address points", () => {
  it("reproduces the circuit fixtures' account owner", async () => {
    const acc = await accountId(KAT.slot, KAT.accSecret);
    const handle = await addressHandle(acc, 0x0b11dn);
    expect(handle).toBe(KAT.handle);
    const nkD = await fixedBase(42n);
    expect(nkD.x).toBe(KAT.addressNkX);
    const w = await authorityWord(
      await fixedBase(3n),
      await recoveryWord(0x7e5c0en, 0n),
    );
    expect(await accountOwner(handle, nkD.x, w)).toBe(KAT.accountOwner);
  });

  // Each address carries its own handle, NK_d and V_d, so two addresses of one account share no item.
  it("two addresses of one account share no item", async () => {
    const acc = await accountId(KAT.slot, KAT.accSecret);
    const nk = 19n;
    const v = 31n;
    const base = await fixedBase(nk);
    const addresses = await Promise.all(
      [
        { blind: 0xb1n, rn: 23n, rv: 41n },
        { blind: 0xb2n, rn: 29n, rv: 43n },
      ].map(async (t) => ({
        handle: await addressHandle(acc, t.blind),
        nkX: (await add(base, await fixedBase(t.rn))).x,
        vX: (await fixedBase(v + t.rv)).x,
      })),
    );
    const items = addresses.map((a) => [a.handle, a.nkX, a.vX]);
    for (const x of items[0]) expect(items[1]).not.toContain(x);
    for (const a of items) expect(a).not.toContain(base.x);
  });

  // Wallet side of one nullifier per note: the one scalar the spend circuit takes for every range of nk + rn.
  it("picks the nullifier scalar whose point is the address point up to sign", async () => {
    const check = async (nk: bigint, rn: bigint) => {
      const s = accountNullifierScalar(nk, rn);
      expect(s).toBeLessThan(P);
      const address = await add(await fixedBase(nk), await fixedBase(rn));
      expect((await fixedBase(s)).x).toBe(address.x);
      return s;
    };
    // below p: the sum as is
    expect(await check(19n, 23n)).toBe(42n);
    // at or above q: the sum less q
    expect(await check((1n << 253n) + 1n, 1n << 253n)).toBe(
      (1n << 254n) + 1n - Q,
    );
    // in [p, q): q minus the sum, whose point is the negated address point
    expect(await check(1n << 253n, P - (1n << 253n) + 3n)).toBe(Q - P - 3n);
    // the mod-p reduction names another point
    const wrong = await fixedBase(((1n << 253n) + (1n << 253n) + 1n) % P);
    const address = await add(
      await fixedBase((1n << 253n) + 1n),
      await fixedBase(1n << 253n),
    );
    expect(wrong.x).not.toBe(address.x);
  });

  it("refuses an address scalar that is zero mod q", () => {
    expect(() => accountNullifierScalar(Q - 5n, 5n)).toThrow(NoteFormatError);
  });
});
