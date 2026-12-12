import { Mnemonic } from "ethers";
import { beforeAll, describe, expect, it } from "vitest";
import { createGroupPost, openGroupCopy } from "../frost/group";
import {
  addressGenerationKey,
  deriveAddress,
  deriveGroupViewing,
  groupRecoveryWords,
  incomingViewingKey,
  type IssuedAddress,
  SpendingKey,
} from "../keys/account";
import {
  AddressDecodeError,
  decodeAddress,
  encodeAddress,
  type AuditorExport,
  decodeExport,
  encodeExport,
  EXPORT_PREFIX,
  ExportError,
  exportAddressViewing,
  exportFullViewing,
  exportIncomingViewing,
  exportNote,
  exportTransaction,
  ExportWindowError,
  kdf,
  KEY_LABELS,
  SeedRoot,
  type AddressViewingExport,
  type FullViewingExport,
  type IncomingViewingExport,
  type NoteExport,
  type TransactionExport,
} from "../keys";
import { encodeBech32m, decodeBech32m } from "../keys/bech32m";
import { fixedBase, FR_MODULUS } from "../note/grumpkin";
import {
  ExportScopeError,
  planRevocation,
  type PoolHistory,
  restoreAccount,
  type RestoredAccount,
  viewAddress,
  viewFull,
  viewIncoming,
  viewNote,
  viewTransaction,
} from "../state";
import { ownedNullifier } from "../tx/outputs";
import {
  KEYSTORE,
  type LiveNote,
  LiveWallet,
  SimulatedPool,
  TEST_POOL,
} from "./helpers/pool";

// One account exports each of its five read keys; each viewer, given only its export and the pool's public history,
// must show exactly its scope, measured against the live wallet that made every note.

const ALICE =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const BOB =
  "legal winner thank year wave sausage worth useful legal winner thank yellow";
const CAROL =
  "letter advice cage absurd amount doctor acoustic avoid letter advice cage above";
const CHAIN = 31337n;
const ASSET = 0xa11cen + CHAIN * (1n << 160n);
const OTHER_ASSET = 0xb0b0n + CHAIN * (1n << 160n);
const C1 = 0xc0ffeen;
const C2 = 0xc0ffee2n;
const SLOT = 5n;

function bigints(value: unknown): bigint[] {
  if (typeof value === "bigint") return [value];
  if (value === null || typeof value !== "object") return [];
  return Object.values(value).flatMap(bigints);
}

function lastLeaf(history: PoolHistory): bigint {
  return history.actions.flatMap((a) => a.outputs).at(-1)?.leafIndex ?? 0n;
}

async function aliceRoot(): Promise<bigint> {
  const bytes = Uint8Array.from(
    Mnemonic.fromPhrase(ALICE).computeSeed().slice(2).match(/../g) ?? [],
    (h) => parseInt(h, 16),
  );
  const words: bigint[] = [];
  for (let at = 0; at < bytes.length; at += 31) {
    let v = 0n;
    for (const b of bytes.subarray(at, at + 31)) v = (v << 8n) | BigInt(b);
    words.push(v);
  }
  return kdf(KEY_LABELS.SEED_ROOT, words);
}

interface Scenario {
  pool: SimulatedPool;
  aliceSeed: SeedRoot;
  alice: LiveWallet;
  aliceSecond: LiveWallet;
  bob: LiveWallet;
  accountId: bigint;
  a: IssuedAddress[];
  startLeaf: bigint;
  early: bigint;
  onKey: bigint;
  onAccount: bigint;
  crossed: bigint;
  sent: { anchor: bigint; payeeViewX: bigint; leaves: bigint[] };
  adaptor: { anchor: bigint; leaves: bigint[] };
  completed: bigint[];
  groupPayment: bigint;
  groupPost: Awaited<ReturnType<typeof createGroupPost>>["post"];
  groupCopySecret: bigint;
  secondPayment: bigint;
}

async function scenario(): Promise<Scenario> {
  const pool = await SimulatedPool.create(CHAIN, C1);
  const aliceSeed = await SeedRoot.fromMnemonic(ALICE);
  const alice = await LiveWallet.of(await aliceSeed.account(0n, null));
  const aliceSecond = await LiveWallet.of(await aliceSeed.account(1n, 0n));
  const bob = await LiveWallet.of(
    await (await SeedRoot.fromMnemonic(BOB)).account(0n, null),
  );
  const carol = await LiveWallet.of(
    await (await SeedRoot.fromMnemonic(CAROL)).account(0n, null),
  );
  const accountId = (await pool.register(alice, 0n, SLOT)).leaf.accountId;
  const words = alice.spending.recovery(TEST_POOL);
  const a = [
    await deriveAddress(alice.gen, words, CHAIN, 0n),
    await deriveAddress(alice.gen, words, CHAIN, 1n),
    await deriveAddress(alice.gen, words, CHAIN, 2n, { accountId }),
  ];
  const bobWords = bob.spending.recovery(TEST_POOL);
  const b0 = await deriveAddress(bob.gen, bobWords, CHAIN, 0n);
  const b1 = await deriveAddress(bob.gen, bobWords, CHAIN, 1n);

  const deposit = await pool.deposit(alice, a[0], 0n, 1_000n, ASSET);
  const bobFunds = await pool.deposit(bob, b0, 0n, 5_000n, ASSET);
  const early = await pool.transfer(
    bob,
    bobFunds,
    { wallet: alice, to: a[1] },
    11n,
    [1n, 2n],
  );
  const startLeaf = lastLeaf(pool.history()) + 1n;
  const onKey = await pool.transfer(
    bob,
    early.change,
    { wallet: alice, to: a[0] },
    300n,
    [3n, 4n],
  );
  await pool.rotateCompliance(C2);
  const onAccount = await pool.transfer(
    bob,
    onKey.change,
    { wallet: alice, to: a[2] },
    200n,
    [5n, 6n],
  );

  const c0 = await deriveAddress(
    carol.gen,
    carol.spending.recovery(TEST_POOL),
    CHAIN,
    0n,
  );
  const carolFunds = await pool.deposit(carol, c0, 0n, 90n, ASSET);
  const crossedTo = {
    ...a[1],
    address: { ...a[1].address, authority: a[0].address.authority },
  };
  const crossed = await pool.transfer(
    carol,
    carolFunds,
    { wallet: null, to: crossedTo },
    9n,
    [0n, 0n],
  );

  const depositNote = alice.noteAt(deposit.leafIndex);
  const sentAnchor = await ownedNullifier(
    alice.fvk,
    CHAIN,
    depositNote,
    pool.ring().byX(depositNote.note.cMintX),
  );
  const sent = await pool.transfer(
    alice,
    depositNote,
    { wallet: bob, to: b1 },
    250n,
    [7n, 8n],
  );
  const adaptorAnchor = await ownedNullifier(
    alice.fvk,
    CHAIN,
    sent.change,
    pool.ring().byX(sent.change.note.cMintX),
  );
  const adaptor = await pool.adaptorSpend(alice, sent.change, 100n, a[0], [
    { assetId: OTHER_ASSET, value: 33n },
  ]);
  const publicPaid = await pool.publicPayment(alice, a[1], 0n, ASSET, 44n);

  const gck = await aliceSeed.groupCopyKey(0n, null);
  const gpk = await fixedBase(0x9a0bn);
  const { post: groupPost, secret: groupSecret } = await createGroupPost({
    gpk,
    threshold: 1,
    transcriptDigest: 1n,
    memberCopyKeys: [gck.publicKey],
  });
  const groupViewing = await deriveGroupViewing(groupSecret, gpk);
  const groupAddress = await deriveAddress(
    addressGenerationKey(await incomingViewingKey(groupViewing)),
    groupRecoveryWords(groupViewing, TEST_POOL),
    CHAIN,
    0n,
  );
  const groupPayment = await pool.transfer(
    bob,
    onAccount.change,
    { wallet: null, to: groupAddress },
    70n,
    [0n, 0n],
  );
  const s0 = await deriveAddress(
    aliceSecond.gen,
    aliceSecond.spending.recovery(TEST_POOL),
    CHAIN,
    0n,
  );
  const second = await pool.transfer(
    bob,
    groupPayment.change,
    { wallet: aliceSecond, to: s0 },
    40n,
    [0n, 0n],
  );

  return {
    pool,
    aliceSeed,
    alice,
    aliceSecond,
    bob,
    accountId,
    a,
    startLeaf,
    early: early.payment,
    onKey: onKey.payment,
    onAccount: onAccount.payment,
    crossed: crossed.payment,
    sent: {
      anchor: sentAnchor,
      payeeViewX: b1.address.viewX,
      leaves: [sent.payment, sent.change.leafIndex],
    },
    adaptor: {
      anchor: adaptorAnchor,
      leaves: [
        adaptor.change.leafIndex,
        ...adaptor.completed.map((n) => n.leafIndex),
      ],
    },
    completed: [
      ...adaptor.completed.map((n) => n.leafIndex),
      publicPaid.leafIndex,
    ],
    groupPayment: groupPayment.payment,
    groupPost,
    groupCopySecret: gck.secret,
    secondPayment: second.payment,
  };
}

function liveNote(n: {
  leafIndex: bigint;
  note: LiveNote["note"];
  nkX: bigint;
  memo: LiveNote["memo"];
}) {
  return { leafIndex: n.leafIndex, note: n.note, nkX: n.nkX, memo: n.memo };
}

function seen(notes: readonly { leafIndex: bigint; note: unknown }[]) {
  return notes.map((n) => n.leafIndex);
}

async function roundTrip<T extends AuditorExport>(exp: T): Promise<T> {
  const text = await encodeExport(exp);
  expect(text.startsWith(`${EXPORT_PREFIX[exp.kind]}1`)).toBe(true);
  const decoded = await decodeExport(text);
  expect(decoded).toEqual(exp);
  expect(await encodeExport(decoded)).toBe(text);
  return decoded as T;
}

describe("auditor exports", () => {
  let s: Scenario;
  let history: PoolHistory;
  let restored: RestoredAccount;
  let full: FullViewingExport;
  let incoming: IncomingViewingExport;
  let exports: {
    full: FullViewingExport;
    incoming: IncomingViewingExport;
    address: AddressViewingExport;
    transaction: TransactionExport;
    note: NoteExport;
  };

  beforeAll(async () => {
    s = await scenario();
    history = s.pool.history();
    restored = await restoreAccount(s.alice.spending, history);
    full = await roundTrip(
      await exportFullViewing(s.alice.spending, {
        chainId: CHAIN,
        pool: TEST_POOL,
        keystoreAccounts: [
          { keystore: KEYSTORE, n: 0n, accountId: s.accountId },
        ],
        highestUsedAddress: restored.nextAddress - 1n,
      }),
    );
    incoming = await roundTrip(
      await exportIncomingViewing(s.alice.spending, {
        chainId: CHAIN,
        pool: TEST_POOL,
        startLeaf: s.startLeaf,
        accountIds: [s.accountId],
        highestUsedAddress: restored.nextAddress - 1n,
        recipient: { provesForAccount: false },
      }),
    );
    const onKey = restored.notes.find((n) => n.leafIndex === s.onAccount);
    if (onKey === undefined) throw new Error("scenario lost a payment");
    exports = {
      full,
      incoming,
      address: await roundTrip(
        await exportAddressViewing(
          await incomingViewingKey(s.alice.fvk),
          s.a[0],
        ),
      ),
      transaction: await roundTrip(
        await exportTransaction(s.alice.fvk, {
          chainId: CHAIN,
          pool: TEST_POOL,
          anchor: s.sent.anchor,
          payees: [{ position: 0n, payeeViewX: s.sent.payeeViewX }],
        }),
      ),
      note: await roundTrip(
        exportNote({
          chainId: CHAIN,
          pool: TEST_POOL,
          leafIndex: onKey.leafIndex,
          cek: onKey.cek,
        }),
      ),
    };
  }, 240_000);

  describe("full viewing key", () => {
    it("reads what a seed-only restore of the account reads, keystore accounts and spends included", async () => {
      const viewed = await viewFull(full, history);
      expect(viewed).toEqual(restored);
      expect(seen(viewed.notes)).toEqual(
        [...s.alice.notes.values()]
          .map((n) => n.leafIndex)
          .sort((x, y) => (x < y ? -1 : 1)),
      );
      expect(viewed.notes.filter((n) => n.spentIn !== null).length).toBe(2);
      expect(viewed.sent.map((p) => p.leafIndex)).toEqual([s.sent.leaves[0]]);
      expect(viewed.keystoreAccounts.map((k) => k.leaf.accountId)).toEqual([
        s.accountId,
      ]);
      expect(viewed.heldApart.map((h) => h.leafIndex)).toEqual([s.crossed]);
    });

    it("reads no group note, no other account's note and no other wallet's partial note", async () => {
      const viewed = await viewFull(full, history);
      const leaves = seen(viewed.notes);
      expect(leaves).not.toContain(s.groupPayment);
      expect(leaves).not.toContain(s.secondPayment);
      const second = await viewFull(
        await exportFullViewing(s.aliceSecond.spending, {
          chainId: CHAIN,
          pool: TEST_POOL,
          keystoreAccounts: [],
          highestUsedAddress: 0n,
        }),
        history,
      );
      expect(seen(second.notes)).toEqual([s.secondPayment]);
      for (const leaf of s.completed)
        expect(seen(second.notes)).not.toContain(leaf);
    });

    it("refuses an address past its window instead of reading it without the owner check", async () => {
      const later = await deriveAddress(
        s.alice.gen,
        s.alice.spending.recovery(TEST_POOL),
        CHAIN,
        restored.nextAddress + 9n,
      );
      const pool = await SimulatedPool.create(CHAIN, C1);
      const alice = await LiveWallet.of(s.alice.spending);
      const bob = await LiveWallet.of(s.bob.spending);
      await pool.register(alice, 0n, SLOT);
      const bobWords = bob.spending.recovery(TEST_POOL);
      const funds = await pool.deposit(
        bob,
        await deriveAddress(bob.gen, bobWords, CHAIN, 0n),
        0n,
        50n,
        ASSET,
      );
      await pool.transfer(bob, funds, { wallet: alice, to: s.a[2] }, 5n, [
        0n,
        0n,
      ]);
      await expect(viewFull(full, pool.history())).resolves.toBeDefined();
      await pool.transfer(
        bob,
        bob.unspent()[0],
        { wallet: alice, to: later },
        5n,
        [0n, 0n],
      );
      await expect(viewFull(full, pool.history())).rejects.toThrow(
        ExportWindowError,
      );
    }, 120_000);
  });

  describe("incoming viewing key from a start leaf", () => {
    it("reads payments to every address of the account from its start leaf, and only those", async () => {
      const viewed = await viewIncoming(incoming, history);
      const expected = [...s.alice.notes.values()]
        .filter((n) => n.origin === "received" && n.leafIndex >= s.startLeaf)
        .map(liveNote);
      expect(expected.map((n) => n.leafIndex)).toEqual([s.onKey, s.onAccount]);
      expect(viewed.notes.map(liveNote)).toEqual(expected);
      expect(viewed.notes.map((n) => [n.d, n.accountId])).toEqual([
        [0n, null],
        [2n, s.accountId],
      ]);
      expect(viewed.heldApart.map((h) => [h.leafIndex, h.reason])).toEqual([
        [s.crossed, "OWNER_NOT_THIS_ADDRESS"],
      ]);
    });

    it("reads no payment below its start leaf, no change, deposit, partial note, sent payment or group note", async () => {
      const leaves = seen((await viewIncoming(incoming, history)).notes);
      for (const leaf of [
        s.early,
        ...s.sent.leaves,
        ...s.adaptor.leaves,
        ...s.completed,
        s.groupPayment,
        s.secondPayment,
      ])
        expect(leaves).not.toContain(leaf);
      for (const n of s.alice.notes.values())
        if (n.origin !== "received") expect(leaves).not.toContain(n.leafIndex);
    });

    it("is refused to a party that also proves for the account", async () => {
      await expect(
        exportIncomingViewing(s.alice.spending, {
          chainId: CHAIN,
          pool: TEST_POOL,
          startLeaf: 0n,
          accountIds: [],
          highestUsedAddress: null,
          recipient: { provesForAccount: true },
        }),
      ).rejects.toThrow(/RECIPIENT_PROVES|proves for the account/);
    });
  });

  describe("address viewing key", () => {
    it("reads payments to its one address and nothing else at that address", async () => {
      const viewed = await viewAddress(exports.address, history);
      expect(viewed.notes.map(liveNote)).toEqual([
        liveNote(s.alice.noteAt(s.onKey)),
      ]);
      expect(viewed.heldApart).toEqual([]);
      const atOne = await viewAddress(
        await exportAddressViewing(
          await incomingViewingKey(s.alice.fvk),
          s.a[1],
        ),
        history,
      );
      expect(seen(atOne.notes)).toEqual([s.early]);
      expect(atOne.heldApart.map((h) => h.leafIndex)).toEqual([s.crossed]);
    });

    it("carries no dk, so it never yields the account's v", () => {
      const exp = exports.address;
      expect(Object.keys(exp.key).sort()).toEqual(["address", "vd"]);
      expect(bigints(exp)).not.toContain(s.alice.fvk.dk);
      expect(bigints(exp)).not.toContain(s.alice.fvk.v);
    });
  });

  describe("one transaction", () => {
    it("reads that transaction's payment and change, and nothing else", async () => {
      const viewed = await viewTransaction(exports.transaction, history);
      expect(seen(viewed.notes)).toEqual(s.sent.leaves);
      expect(viewed.notes[0].note.value).toBe(250n);
      expect(viewed.notes[1].note).toEqual(
        s.alice.noteAt(s.sent.leaves[1]).note,
      );
      expect(viewed.heldApart).toEqual([]);
    });

    it("reads an adaptor spend's change and completed partial notes, and holds apart a payment whose payee it was not given", async () => {
      const adaptor = await viewTransaction(
        await exportTransaction(s.alice.fvk, {
          chainId: CHAIN,
          pool: TEST_POOL,
          anchor: s.adaptor.anchor,
          payees: [],
        }),
        history,
      );
      expect(seen(adaptor.notes)).toEqual(s.adaptor.leaves);
      const unnamed = await viewTransaction(
        await exportTransaction(s.alice.fvk, {
          chainId: CHAIN,
          pool: TEST_POOL,
          anchor: s.sent.anchor,
          payees: [],
        }),
        history,
      );
      expect(seen(unnamed.notes)).toEqual([s.sent.leaves[1]]);
      expect(unnamed.heldApart.map((h) => h.leafIndex)).toEqual([
        s.sent.leaves[0],
      ]);
    });
  });

  describe("one note", () => {
    it("reads its one note and refuses any other leaf", async () => {
      const exp = exports.note;
      const viewed = await viewNote(exp, history);
      expect(liveNote(viewed)).toEqual(liveNote(s.alice.noteAt(s.onAccount)));
      for (const leaf of [s.onKey, s.early, s.crossed, s.groupPayment])
        await expect(
          viewNote({ ...exp, leafIndex: leaf }, history),
        ).rejects.toThrow(ExportScopeError);
    });
  });

  describe("scope", () => {
    it("no export holds a signing, keystore, recovery, group-copy or root secret, and none signs as the account", async () => {
      const root = await aliceRoot();
      expect((await SpendingKey.derive(root, 0n)).fullViewingKey).toEqual(
        s.alice.fvk,
      );
      const accountRoot = await kdf(KEY_LABELS.ACCOUNT, [root, 0n]);
      const ask = await kdf(KEY_LABELS.ASK, [accountRoot]);
      const rsRoot = await kdf(KEY_LABELS.RECOVERY_ROOT, [accountRoot]);
      const forbidden = [
        root,
        accountRoot,
        ask,
        rsRoot,
        await s.alice.spending.keystoreSecret(CHAIN, KEYSTORE, 0n),
        s.groupCopySecret,
        ...(await Promise.all(
          [0n, 1n, 2n, 3n].map(
            async (i) => (await s.aliceSeed.groupCopyKey(i, 3n)).secret,
          ),
        )),
        ...(await Promise.all(
          s.a.map((issued) =>
            kdf(KEY_LABELS.DIV_RECOVERY, [
              rsRoot,
              CHAIN,
              BigInt(TEST_POOL),
              issued.d,
              issued.account?.accountId ?? 0n,
            ]),
          ),
        )),
      ];
      for (const exp of Object.values(exports)) {
        const scalars = bigints(exp);
        for (const secret of forbidden) expect(scalars).not.toContain(secret);
        for (const x of scalars)
          if (x > 0n && x < FR_MODULUS)
            expect((await fixedBase(x)).x).not.toBe(s.alice.fvk.AK.x);
      }
    }, 120_000);

    it("only the full viewing key holds nk, and only the account tiers hold v or dk", async () => {
      const NK = await fixedBase(s.alice.fvk.nk);
      for (const [kind, exp] of Object.entries(exports)) {
        const scalars = bigints(exp);
        expect(scalars.includes(s.alice.fvk.nk)).toBe(kind === "full");
        expect(scalars.includes(s.alice.fvk.int)).toBe(kind === "full");
        expect(scalars.includes(s.alice.fvk.ovk)).toBe(kind === "full");
        expect(scalars.includes(s.alice.fvk.dk)).toBe(
          kind === "full" || kind === "incoming",
        );
        if (kind !== "full")
          for (const x of scalars)
            if (x > 0n && x < FR_MODULUS)
              expect((await fixedBase(x)).x).not.toBe(NK.x);
      }
    }, 120_000);

    it("no export opens the group copy sealed to the account's seed", async () => {
      expect(
        await openGroupCopy(
          s.groupPost,
          s.groupPost.copies[0],
          s.groupCopySecret,
        ),
      ).not.toBeNull();
      for (const exp of Object.values(exports))
        for (const x of bigints(exp))
          if (x > 0n && x < FR_MODULUS)
            expect(
              await openGroupCopy(s.groupPost, s.groupPost.copies[0], x),
            ).toBeNull();
    }, 120_000);

    it("the recovery words an export carries are the public words of the account's address strings", () => {
      const forms = 1 + full.recovery.accountIds.length;
      expect(full.recovery.words[0 * forms]).toBe(s.a[0].address.recovery);
      expect(full.recovery.words[1 * forms]).toBe(s.a[1].address.recovery);
      expect(full.recovery.words[2 * forms + 1]).toBe(s.a[2].address.recovery);
    });

    it("every viewer refuses a history of another chain or pool", async () => {
      const elsewhere = { ...history, chainId: CHAIN + 1n };
      await expect(viewFull(full, elsewhere)).rejects.toThrow(ExportScopeError);
      await expect(viewIncoming(incoming, elsewhere)).rejects.toThrow(
        ExportScopeError,
      );
      await expect(
        viewTransaction(exports.transaction, elsewhere),
      ).rejects.toThrow(ExportScopeError);
      await expect(viewNote(exports.note, elsewhere)).rejects.toThrow(
        ExportScopeError,
      );
      await expect(
        viewAddress(exports.address, {
          ...history,
          pool: "0x00000000000000000000000000000000000000b2",
        }),
      ).rejects.toThrow(ExportScopeError);
    });
  });

  describe("strings", () => {
    it("each kind has its own prefix, and no export decodes as an address or the reverse", async () => {
      expect(new Set(Object.values(EXPORT_PREFIX)).size).toBe(5);
      const address = await encodeAddress(s.a[0].address);
      await expect(decodeExport(address)).rejects.toThrow(ExportError);
      for (const exp of Object.values(exports))
        await expect(decodeAddress(await encodeExport(exp))).rejects.toThrow(
          AddressDecodeError,
        );
    });

    it("refuses a mistyped string, another version, a trailing byte and a field of p or more", async () => {
      const text = await encodeExport(exports.note);
      const flipped = `${text.slice(0, -1)}${text.endsWith("q") ? "p" : "q"}`;
      await expect(decodeExport(flipped)).rejects.toThrow(/checksum/);
      const { hrp, payload } = decodeBech32m(text);
      const v2 = Uint8Array.from(payload);
      v2[0] = 2;
      await expect(decodeExport(encodeBech32m(hrp, v2))).rejects.toThrow(
        /version 2/,
      );
      await expect(
        decodeExport(encodeBech32m(hrp, Uint8Array.from([...payload, 0]))),
      ).rejects.toThrow(/follow the last field/);
      const overflow = Uint8Array.from(payload);
      overflow.fill(0xff, payload.length - 32);
      await expect(decodeExport(encodeBech32m(hrp, overflow))).rejects.toThrow(
        /element of Fr/,
      );
      await expect(
        decodeExport(encodeBech32m(EXPORT_PREFIX.full, payload)),
      ).rejects.toThrow(ExportError);
    });
  });

  describe("forged strings", () => {
    it("refuses an address export whose view scalar does not open its address", async () => {
      const forged = await encodeExport({
        kind: "address",
        key: { ...exports.address.key, vd: exports.address.key.vd + 1n },
      });
      await expect(decodeExport(forged)).rejects.toThrow(/does not open/);
    });

    it("a transaction export that names a payee at another position opens no payment", async () => {
      const wrong = await viewTransaction(
        await exportTransaction(s.alice.fvk, {
          chainId: CHAIN,
          pool: TEST_POOL,
          anchor: s.sent.anchor,
          payees: [{ position: 1n, payeeViewX: s.sent.payeeViewX }],
        }),
        history,
      );
      expect(seen(wrong.notes)).toEqual([s.sent.leaves[1]]);
      expect(wrong.heldApart.map((h) => h.leafIndex)).toEqual([
        s.sent.leaves[0],
      ]);
    });
  });

  describe("revoke", () => {
    it("moves to a fresh account and sweeps; old exports read the past and nothing that lands after", async () => {
      const pool = s.pool;
      const plan = await planRevocation(s.aliceSeed, restored, {
        highestActiveAccount: 1n,
        chainId: CHAIN,
        pool: TEST_POOL,
      });
      expect(plan.fresh.account).toBe(2n);
      expect(plan.sweep.map((n) => n.leafIndex)).toEqual(
        s.alice
          .unspent()
          .map((n) => n.leafIndex)
          .sort((x, y) => (x < y ? -1 : 1)),
      );
      const fresh = await LiveWallet.of(plan.fresh);
      for (const n of plan.sweep)
        await pool.transfer(
          s.alice,
          s.alice.noteAt(n.leafIndex),
          { wallet: fresh, to: plan.sweepTo },
          n.note.value,
          [0n, 0n],
        );
      const payerAddress = await deriveAddress(
        fresh.gen,
        fresh.spending.recovery(TEST_POOL),
        CHAIN,
        1n,
      );
      const after = await pool.transfer(
        s.bob,
        s.bob.unspent()[0],
        { wallet: fresh, to: payerAddress },
        12n,
        [0n, 0n],
      );
      const later = pool.history();

      const oldFull = await viewFull(full, later);
      const left = oldFull.notes.filter((n) => n.spentIn === null);
      expect(left.length).toBe(plan.sweep.length);
      expect(left.every((n) => n.note.value === 0n)).toBe(true);
      expect(oldFull.sent.length).toBe(1 + plan.sweep.length);
      expect(seen(oldFull.notes)).not.toContain(after.payment);
      expect(seen((await viewIncoming(incoming, later)).notes)).toEqual([
        s.onKey,
        s.onAccount,
      ]);
      const freshRestore = await restoreAccount(plan.fresh, later);
      expect(seen(freshRestore.notes)).toContain(after.payment);
      expect(freshRestore.notes.length).toBe(plan.sweep.length + 1);
      for (const n of freshRestore.notes)
        expect(seen(oldFull.notes)).not.toContain(n.leafIndex);
    }, 240_000);
  });
});
