import { describe, it, expect } from "vitest";
import { keccak256, toUtf8Bytes } from "ethers";
import { ENC_DOMAIN, PSI_DOMAIN } from "../crypto/constants.js";
import {
  ACTION_JOIN,
  ACTION_SPLIT,
  ACTION_TRANSFER,
  ACTION_WITHDRAW,
  SCHNORR_DOMAIN,
} from "../tss/domains.js";
import { scalarBaseMul, SUBORDER } from "../tss/bjj.js";
import {
  ACCOUNT_DOMAIN,
  ACTION_KEYSTORE,
  EMPTY_ROOT,
  KEY_DOMAIN,
  KS_DEPTH,
  KeystoreInputError,
  KeystoreOp,
  KeystoreTransitionError,
  KeystoreTree,
  LEAF_DOMAIN,
  RECOVERY_DOMAIN,
  ROTATION_DELAY,
  accountId,
  actionMessage,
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

const P =
  21888242871839275222246405745257275088548364400416034343698204186575808495617n;
const domainOf = (label: string): bigint =>
  BigInt(keccak256(toUtf8Bytes(label))) % P;

// Golden vector shared with Noir keystore_register / keystore_rotate kat_tests.nr and evm Keystore.test.ts.
const KAT = {
  chainId: 31337n,
  slot: 777n,
  accSecret: 0x0a11ce5ec2e7n,
  nkHash: 0x0b0b5eedn,
  now: 1_795_000_000n,
  account: 0x2c6fd1b3c01751369f21253e311d095c662e2d57559d42e59e9ce5cfb4024e77n,
  ownerCommit:
    0x2f738d7f5582f03719efd7fc4eece25ef15d1e3a14ca88bfd85e030609fb315bn,
  recoveryCommit:
    0x2fecd1ace380e1cc83409d9f392c4bcf9941f654d22ea124c4d86b7579be67bdn,
  nextCommit:
    0x29f2974b28f8318678b2e5476b3cabb9c3b1269c25a21e872790db5bc8c091d1n,
  freshCommit:
    0x207116c37c0c0371ac18cba28cbc47a0e689750b5b9e063ac132db7d263c7bddn,
  rootRegistered:
    0x2736fbe84bc14e50d78e04e56261f8e0d930a5e92f1bca8ca816a406372c2223n,
  rootScheduled:
    0x24554d8404ac88480e319771d1c5afbb59b8bcba2bf6057e6c900773af85126en,
  rootRecovered:
    0x1c7cd3b3f2e1e8c3b92dfaf7bb1125716f500e358d172fe9063e043b867ef843n,
  leafRegistered:
    0x0c58da1d8a3418ff17ddc4fd5fe874c706c41dc93b8e986ba5029cf2273280c3n,
  leafScheduled:
    0x23069fcad54dfbae61d6ee554b9e85c1c0b80cf1828d7db5bab40410e64ddae7n,
  leafRecovered:
    0x10080cfee748bd77682fa4ca47a3869ddba6740a25e413e4d46223f88f495538n,
  msgSchedule:
    0x075c981a21928f8bae7596978b81994975ca2ae8f9b1a75c271f5419185628b1n,
  msgRecover:
    0x194765a64c6e132f608a4acb51c2cecca3ec1410ca278728b7e6c6727e8ee9ben,
  sigSchedule: {
    r: [
      0x0ecb25d6f1cb4eb689c6df0fe449837a5e82b0d9bbeeee4d2cdf0823e79dc218n,
      0x243d6513d7d812c2744736a13516acb8dcfc161eba391cad1a462769d4a2df80n,
    ] as [bigint, bigint],
    z: 0x00cb6e7e445f5844f6553b9e55e37101264cb785fd866a5697b0cd15aaeea4ean,
  },
  sigRecover: {
    r: [
      0x042ce255c8dd15177b5b18791282ae46f77172429883a6e2cda52685dcac18a1n,
      0x1d464c48e5169179c4ca9ecae8ca060f9e6f1732358bfa2ac2496827f8e404d8n,
    ] as [bigint, bigint],
    z: 0x041a9a5a94778b08705fc4dfff2b9d9a821f5d227de277b253f131fdbf26781en,
  },
};
const owner = scalarBaseMul(789n);
const next = scalarBaseMul(790n);
const guardian = scalarBaseMul(791n);
const fresh = scalarBaseMul(792n);

async function registered(): Promise<KeystoreLeaf> {
  return registrationLeaf({
    slot: KAT.slot,
    accSecret: KAT.accSecret,
    nkHash: KAT.nkHash,
    spendKey: owner,
    recoveryKey: guardian,
  });
}

describe("keystore domain tags", () => {
  it("are keccak256(label) % BN254_Fr", () => {
    expect(LEAF_DOMAIN).toBe(domainOf("hisoka.keystore.leaf.v1"));
    expect(ACCOUNT_DOMAIN).toBe(domainOf("hisoka.keystore.account.v1"));
    expect(KEY_DOMAIN).toBe(domainOf("hisoka.keystore.key.v1"));
    expect(RECOVERY_DOMAIN).toBe(domainOf("hisoka.keystore.recovery.v1"));
    expect(ACTION_KEYSTORE).toBe(domainOf("hisoka.frost.action.keystore.v1"));
  });

  it("are pairwise distinct from each other and from every repo tag", () => {
    const tags = [
      LEAF_DOMAIN,
      ACCOUNT_DOMAIN,
      KEY_DOMAIN,
      RECOVERY_DOMAIN,
      ACTION_KEYSTORE,
      ENC_DOMAIN,
      PSI_DOMAIN,
      SCHNORR_DOMAIN,
      ACTION_WITHDRAW,
      ACTION_TRANSFER,
      ACTION_SPLIT,
      ACTION_JOIN,
    ];
    expect(new Set(tags).size).toBe(tags.length);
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

  it("SCHEDULE then RECOVER: leaves, roots, messages and signatures", async () => {
    const reg = await registered();
    const nextC = await keyCommit(reg.accountId, next);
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
    expect(await verifyKeystoreSignature(owner, m1, KAT.sigSchedule)).toBe(
      true,
    );

    const freshC = await keyCommit(reg.accountId, fresh);
    expect(freshC).toBe(KAT.freshCommit);
    const rec = nextLeaf(KeystoreOp.Recover, sch, KAT.now + 60n, freshC);
    expect(await leafHash(rec)).toBe(KAT.leafRecovered);
    const m2 = await actionMessage({
      chainId: KAT.chainId,
      op: KeystoreOp.Recover,
      slot: KAT.slot,
      oldLeaf: KAT.leafScheduled,
      newLeaf: KAT.leafRecovered,
    });
    expect(m2).toBe(KAT.msgRecover);
    expect(await verifyKeystoreSignature(guardian, m2, KAT.sigRecover)).toBe(
      true,
    );

    const tree = await KeystoreTree.create();
    await tree.set(KAT.slot, KAT.leafRegistered);
    expect(await tree.set(KAT.slot, KAT.leafScheduled)).toBe(KAT.rootScheduled);
    expect(await tree.set(KAT.slot, KAT.leafRecovered)).toBe(KAT.rootRecovered);
  });

  it("separates key from recovery commitments and binds the account to its slot", async () => {
    const acc = await accountId(KAT.slot, KAT.accSecret);
    expect(await recoveryCommit(acc, guardian)).not.toBe(
      await keyCommit(acc, guardian),
    );
    expect(await accountId(KAT.slot + 1n, KAT.accSecret)).not.toBe(acc);
  });
});

describe("keystore mutation rules (mirror of keystore_lib rotate)", () => {
  const leaf = (over: Partial<KeystoreLeaf>): KeystoreLeaf => ({
    accountId: KAT.account,
    nkHash: KAT.nkHash,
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
        "recovered key commitment must be non-zero",
      ],
      [KeystoreOp.Cancel, leaf({}), 1n, 0n, "no scheduled key to cancel"],
      [
        KeystoreOp.Cancel,
        leaf({ pendingCommit: KAT.nextCommit, pendingEta: 10n }),
        10n,
        0n,
        "scheduled key already live; recover instead",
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
    const m = KAT.msgRecover;
    const a = await signKeystoreAction(791n, m);
    const b = await signKeystoreAction(791n, m);
    expect(await verifyKeystoreSignature(guardian, m, a)).toBe(true);
    expect(a.r).not.toEqual(b.r);
    expect(await verifyKeystoreSignature(guardian, m + 1n, a)).toBe(false);
    expect(await verifyKeystoreSignature(owner, m, a)).toBe(false);
    expect(
      await verifyKeystoreSignature(guardian, m, { r: a.r, z: a.z + 1n }),
    ).toBe(false);
  });

  it("refuses a signing key outside [1, SUBORDER)", async () => {
    await expect(signKeystoreAction(0n, 1n)).rejects.toThrow(
      KeystoreInputError,
    );
    await expect(signKeystoreAction(SUBORDER, 1n)).rejects.toThrow(
      KeystoreInputError,
    );
  });
});
