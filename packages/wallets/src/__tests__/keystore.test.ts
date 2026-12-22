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
import { BASE_VECTORS, point } from "./helpers/baseVectors.js";

const P = FR_MODULUS;
const Q = GRUMPKIN_ORDER;

// Golden vector shared with evm note-lib.test.ts. Keys are k * G for small k: spend key 2, next 3, guardian 5,
// fresh 1.
const KAT = {
  chainId: 31337n,
  slot: 777n,
  accSecret: 0x0a11ce5ec2e7n,
  now: 1_795_000_000n,
  account: 0x55757fe75866befdab7da9dd77ddb2ebd96a664e56b7972e3c4f3a6539a85346n,
  ownerCommit:
    0x36af227c5797f877e6dc892d09a64a746d4fb7a4a827095805431c0715aa66b4n,
  recoveryCommit:
    0x57d32250119411b9934b2b45721d2a751f920f4dc9b7a9c0a8c9028638692554n,
  nextCommit:
    0x47d1dd367c4fcb7b43c8b026a142e97615a1c6601e3e0baa6a4a1a441613934fn,
  freshCommit:
    0x1b12d97ca1321b36e7d6af59d0882b49d07970ea40f77ff66fc2eb999df83112n,
  rootRegistered:
    0x184319a7446c34a33c49371138b9ca7b7b4194f579e4f20ea60ac92d91c28b16n,
  rootScheduled:
    0x0d48a7534bee2176635a2ab902a0aef05f5998f75e64b75de10e14a26f9a3ae7n,
  rootRecovered:
    0x36474ff598b71c4752829ff8071cfd172595ad5fe6aafec3fb102426b6abfb55n,
  rootCancelled:
    0x4ec25a3fe98e9000e0372128388c14de88d350b04ffdff869f42fa1540f67c67n,
  leafRegistered:
    0x4fc4d453e7b1a2a2087fb08db5a9a7b789adccd0cd1775119408f95b40cb7365n,
  leafScheduled:
    0x36caa7d01d294d253343f69b43a6295133981f40da406a5d1474a79adb9bd00cn,
  leafRecovered:
    0x1f5f825e005d4f4e2f5b206915835121a5c64d08fdd83b0cffd1bd9935289978n,
  leafCancelled:
    0x647e9e16cded38a7759d6e17f6b33d7bbd6acd73d5f4b12b5e71ef7f9a7bcd8bn,
  recoveryEta: 1_795_172_860n,
  msgSchedule:
    0x56c753414dd9155453ad291d74ebdbf58f3087e4a61d9dd284bd6b9ab6f453b6n,
  // Signed with key 2 and nonce 0x1234567.
  sigSchedule: {
    r: {
      x: 0x25755828961e9a4f3db7936302ad1b7433a874bdb89f4e5a45e550e03aa9c195n,
      y: 0x137597c788a4a9930f62259546201ebd4a25ed7b50e48700d52b548a930452b1n,
    },
    z: 0x0d0652920b79f70ced9426cc456f2145c1b2d01d0c70201d4bf8637cc3e498cdn,
  },
  // The circuit fixtures' account address: blind 0x0b11d, address nullifier scalar 42.
  handle: 0x0a27439021492fb5f86a2f1cfb0e82d3533ca427071dfb54dc8f40e3ac6c383bn,
  addressNkX:
    0x726eb0a6a771cf64c0b79a42d52455b162dddb409b6c8b93005234544faa05dan,
  accountOwner:
    0x0780aa41a8f6f88751d4ab9d6fb1a9a751269882f4cf89a79a443018d352d5d0n,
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
      0x2b0fc7781cd2f3964f19b67ac887db24c569f7341600e1467ee124d6e4c24123n,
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

  it("commits only to a key a signature can answer for", async () => {
    const off = BASE_VECTORS.offSubgroup;
    const owner = await fixedBase(2n);
    for (const bad of [
      point(off.identity),
      point(off.order2),
      point(off.order4),
      point(off.order8),
      point(off.mixed),
      point(off.offCurve),
      { x: 0n, y: 0n },
    ]) {
      const reg = { slot: KAT.slot, accSecret: KAT.accSecret, spendKey: owner };
      for (const [field, attempt] of [
        ["spendKey", () => keyCommit(KAT.account, bad)],
        ["recoveryKey", () => recoveryCommit(KAT.account, bad)],
        ["spendKey", () => registrationLeaf({ ...reg, spendKey: bad })],
        ["recoveryKey", () => registrationLeaf({ ...reg, recoveryKey: bad })],
      ] as const) {
        const err: unknown = await attempt().catch((e: unknown) => e);
        expect(err).toBeInstanceOf(KeystoreInputError);
        expect((err as KeystoreInputError).field).toBe(field);
      }
    }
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

  it("refuses a signing key outside [1, p) or zero modulo the group order", async () => {
    await expect(signKeystoreAction(0n, 1n)).rejects.toThrow(
      KeystoreInputError,
    );
    await expect(signKeystoreAction(P, 1n)).rejects.toThrow(KeystoreInputError);
    for (const k of [1n, 2n, 8n])
      await expect(signKeystoreAction(k * Q, 1n)).rejects.toThrow(
        KeystoreInputError,
      );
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
  it("picks the nullifier scalar below q whose point is the address point", async () => {
    const check = async (nk: bigint, rn: bigint) => {
      const s = accountNullifierScalar(nk, rn);
      expect(s).toBeLessThan(Q);
      const address = await add(await fixedBase(nk), await fixedBase(rn));
      expect(await fixedBase(s)).toEqual(address);
      return s;
    };
    // below q: the sum as is
    expect(await check(19n, 23n)).toBe(42n);
    // at or above q: the sum less q
    expect(await check(Q - 1n, 44n)).toBe(43n);
    expect(await check(Q + 19n, 3n * Q + 23n)).toBe(42n);
    // both words at the top of Fr, whose sum passes r
    await check(P - 1n, P - 2n);
    // the mod-r reduction names another point
    const wrong = await fixedBase((P - 1n + (P - 2n)) % P);
    const address = await add(await fixedBase(P - 1n), await fixedBase(P - 2n));
    expect(wrong.x).not.toBe(address.x);
  });

  it("refuses an address scalar that is zero mod q", () => {
    expect(() => accountNullifierScalar(Q - 5n, 5n)).toThrow(NoteFormatError);
    expect(() => accountNullifierScalar(3n * Q - 5n, 4n * Q + 5n)).toThrow(
      NoteFormatError,
    );
  });
});
