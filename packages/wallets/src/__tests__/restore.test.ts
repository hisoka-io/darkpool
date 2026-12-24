import { beforeAll, describe, expect, it } from "vitest";
import { deriveAddress } from "../keys/account";
import { addressOwner, ScanGapError, SeedRoot } from "../keys";
import {
  issueAddress,
  poolHistoryFromJson,
  poolHistoryToJson,
  type RestoredAccount,
  restoreAccount,
  restoreSeed,
} from "../state";
import { LiveWallet, SimulatedPool, TEST_POOL } from "./helpers/pool";
import { withPartialAndModuleActions } from "./helpers/chainLogs";
import { ComplianceKeyRing } from "../state/complianceKeys";
import { ownedNullifier, selfOutputOf } from "../tx/outputs";
import { keyOwner, packParents } from "../note/note";

const ALICE =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const BOB =
  "legal winner thank year wave sausage worth useful legal winner thank yellow";
const CAROL =
  "letter advice cage absurd amount doctor acoustic avoid letter advice cage above";
const CHAIN = 31337n;
const ASSET = 0xa11cen + CHAIN * (1n << 160n);
const C1 = 0xc0ffeen;
const C2 = 0xc0ffee2n;

interface Scenario {
  pool: SimulatedPool;
  alice: LiveWallet;
  aliceSecond: LiveWallet;
  bob: LiveWallet;
}

// Two compliance keys, key and account addresses, two keystore accounts with a skipped registration number, two
// deposit lanes with a burned counter and an unused lane between them, every spend circuit, payments both ways, a
// crossed payment, a second account, and an unrelated wallet's traffic in between.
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

  const accountA = await pool.register(alice, 0n, 5n);
  await pool.register(alice, 2n, 9n);
  const bobAccount = await pool.register(bob, 0n, 11n);
  await pool.schedule(accountA, 1_000n, 0x5eedn);

  const a0 = await deriveAddress(
    alice.gen,
    alice.spending.recovery(TEST_POOL),
    CHAIN,
    0n,
  );
  const a2 = await deriveAddress(
    alice.gen,
    alice.spending.recovery(TEST_POOL),
    CHAIN,
    2n,
    {
      accountId: accountA.leaf.accountId,
    },
  );
  const big = await pool.deposit(alice, a0, 0n, 1_000n, ASSET);
  const onAccount = await pool.deposit(alice, a2, 0n, 500n, ASSET);
  await pool.failedDeposit(alice, 0n);
  await pool.deposit(alice, a0, 0n, 70n, ASSET);
  await pool.deposit(alice, a0, 2n, 30n, ASSET);

  const c0 = await deriveAddress(
    carol.gen,
    carol.spending.recovery(TEST_POOL),
    CHAIN,
    0n,
  );
  const carolNote = await pool.deposit(carol, c0, 0n, 900n, ASSET);
  const b0 = await deriveAddress(
    bob.gen,
    bob.spending.recovery(TEST_POOL),
    CHAIN,
    0n,
  );
  const carolChange = (
    await pool.transfer(carol, carolNote, { wallet: bob, to: b0 }, 50n, [
      1n,
      1n,
    ])
  ).change;

  const b4 = await deriveAddress(
    bob.gen,
    bob.spending.recovery(TEST_POOL),
    CHAIN,
    4n,
  );
  const keyChange = (
    await pool.transfer(alice, big, { wallet: bob, to: b4 }, 300n, [7n, 8n])
  ).change;

  await pool.rotateCompliance(C2);
  const b1 = await deriveAddress(
    bob.gen,
    bob.spending.recovery(TEST_POOL),
    CHAIN,
    1n,
    {
      accountId: bobAccount.leaf.accountId,
    },
  );
  const accountChange = (
    await pool.transfer(alice, onAccount, { wallet: bob, to: b1 }, 200n, [
      9n,
      10n,
    ])
  ).change;
  await pool.withdraw(alice, accountChange, 100n);
  const [p, q] = await pool.split(alice, keyChange, 400n);
  await pool.join(alice, p, q);

  const a5 = await deriveAddress(
    alice.gen,
    alice.spending.recovery(TEST_POOL),
    CHAIN,
    5n,
  );
  const a6 = await deriveAddress(
    alice.gen,
    alice.spending.recovery(TEST_POOL),
    CHAIN,
    6n,
  );
  const crossed = {
    ...a5,
    address: { ...a5.address, authority: a6.address.authority },
  };
  const carolRest = (
    await pool.transfer(carol, carolChange, { wallet: null, to: crossed }, 5n, [
      0n,
      0n,
    ])
  ).change;
  await pool.withdraw(carol, carolRest, 10n);

  const s0 = await deriveAddress(
    aliceSecond.gen,
    aliceSecond.spending.recovery(TEST_POOL),
    CHAIN,
    0n,
  );
  await pool.deposit(aliceSecond, s0, 0n, 40n, ASSET);
  return { pool, alice, aliceSecond, bob };
}

function liveView(w: LiveWallet) {
  return [...w.notes.values()]
    .sort((a, b) => (a.leafIndex < b.leafIndex ? -1 : 1))
    .map((n) => ({
      leafIndex: n.leafIndex,
      note: n.note,
      d: n.d,
      nkX: n.nkX,
      holder: n.holder,
      origin: n.origin,
      mintedIn: n.mintedIn,
      spentIn: n.spentIn,
      memo: n.memo,
    }));
}

function restoredView(r: RestoredAccount) {
  return r.notes.map((n) => ({
    leafIndex: n.leafIndex,
    note: n.note,
    d: n.d,
    nkX: n.nkX,
    holder: n.holder,
    origin: n.origin,
    mintedIn: n.mintedIn,
    spentIn: n.spentIn,
    memo: n.memo,
  }));
}

describe("seed-only restore", () => {
  let s: Scenario;
  let alice: RestoredAccount;
  let aliceAll: RestoredAccount[];
  let bob: RestoredAccount;

  beforeAll(async () => {
    s = await scenario();
    const accounts = await restoreSeed(
      await SeedRoot.fromMnemonic(ALICE),
      s.pool.history(),
    );
    aliceAll = accounts;
    alice = accounts[0];
    bob = (
      await restoreSeed(await SeedRoot.fromMnemonic(BOB), s.pool.history())
    )[0];
  }, 120_000);

  it("restores received payments to key and account addresses, with memo", () => {
    const received = (w: LiveWallet) =>
      liveView(w).filter((n) => n.origin === "received");
    expect(restoredView(bob).filter((n) => n.origin === "received")).toEqual(
      received(s.bob),
    );
    expect(
      received(s.bob)
        .map((n) => n.holder.kind)
        .sort(),
    ).toEqual(["account", "key", "key"]);
  });

  it("restores change of every spend circuit, account change under its seed-derived blind", () => {
    const change = liveView(s.alice).filter((n) => n.origin === "change");
    expect(restoredView(alice).filter((n) => n.origin === "change")).toEqual(
      change,
    );
    expect(change.length).toBe(6);
    expect(change.some((n) => n.holder.kind === "account")).toBe(true);
  });

  it("restores deposits on every lane and the highest counter of each lane", async () => {
    const deposits = liveView(s.alice).filter((n) => n.origin === "deposit");
    expect(restoredView(alice).filter((n) => n.origin === "deposit")).toEqual(
      deposits,
    );
    expect(alice.depositLanes).toEqual([
      { lane: 0n, highestCounter: 3n },
      { lane: 2n, highestCounter: 0n },
    ]);
    expect(await s.alice.lane(0n).state()).toEqual({
      kind: "deposit",
      next: 4n,
      landedHigh: 3n,
    });
  });

  it("restores every sent payment with its payee's view key, owner, NK_d.x, value and memo", async () => {
    expect(alice.sent.map((p) => p.leafIndex)).toEqual(
      s.alice.sent.map((p) => p.leafIndex),
    );
    for (const [i, live] of s.alice.sent.entries()) {
      const got = alice.sent[i];
      expect(got.payeeViewX).toBe(live.payeeViewX);
      expect(got.opened.note.owner).toBe(
        await addressOwner(live.payee.address),
      );
      expect(got.opened.nkX).toBe(live.payee.address.nkX);
      expect(got.opened.note.value).toBe(live.value);
      expect(got.opened.memo).toEqual(live.memo);
    }
    expect(alice.sent.length).toBe(2);
  });

  it("restores which notes are spent and by which action", () => {
    const spent = (v: { spentIn: number | null; leafIndex: bigint }[]) =>
      v.map((n) => [n.leafIndex, n.spentIn]);
    expect(spent(restoredView(alice))).toEqual(spent(liveView(s.alice)));
    expect(restoredView(alice).filter((n) => n.spentIn === null).length).toBe(
      4,
    );
  });

  it("restores the issued addresses notes landed on and the next address index", () => {
    const key = (a: { d: bigint; account: { accountId: bigint } | null }) =>
      `${a.d}:${a.account?.accountId ?? "key"}`;
    expect(alice.addresses.map(key).sort()).toEqual(
      [...s.alice.issued.keys()].sort(),
    );
    expect(bob.addresses.map(key).sort()).toEqual(
      [...s.bob.issued.keys()].sort(),
    );
    expect(alice.nextAddress).toBe(6n);
    expect(bob.nextAddress).toBe(5n);
  });

  it("restores every keystore account past a skipped registration number, with its current leaf", () => {
    expect(
      alice.keystoreAccounts.map(({ n, slot, leaf }) => ({ n, slot, leaf })),
    ).toEqual(s.alice.keystoreAccounts.map((a) => ({ ...a })));
    expect(alice.keystoreAccounts.map((a) => a.leaf.version)).toEqual([2n, 1n]);
    expect(bob.keystoreAccounts.map((a) => a.slot)).toEqual([11n]);
    for (const a of [...alice.keystoreAccounts, ...bob.keystoreAccounts])
      expect(a.keystore).toBe(s.pool.history().keystore.address);
  });

  it("marks a keystore account whose scheduled key the seed does not derive", () => {
    expect(alice.keystoreAccounts.map((a) => a.seedKey)).toEqual([
      { stored: true, scheduled: false },
      { stored: true, scheduled: null },
    ]);
    expect(bob.keystoreAccounts.map((a) => a.seedKey)).toEqual([
      { stored: true, scheduled: null },
    ]);
  });

  it("holds a payment that crosses one address's tag with another owner apart and counts the address as used", () => {
    expect(alice.heldApart).toEqual([
      expect.objectContaining({ d: 5n, reason: "OWNER_NOT_THIS_ADDRESS" }),
    ]);
    expect(alice.notes.some((n) => n.d === 5n)).toBe(false);
  });

  it("finds the second account of the seed and nothing of a third", async () => {
    expect(aliceAll.map((a) => a.account)).toEqual([0n, 1n]);
    const seed = await SeedRoot.fromMnemonic(ALICE);
    await expect(seed.account(2n, 0n)).rejects.toBeInstanceOf(ScanGapError);
    await expect(seed.account(1n, null)).rejects.toBeInstanceOf(ScanGapError);
    expect(restoredView(aliceAll[1])).toEqual(liveView(s.aliceSecond));
    const third = await restoreAccount(
      await (await SeedRoot.fromMnemonic(ALICE)).account(2n, 1n),
      s.pool.history(),
    );
    expect(third.notes).toEqual([]);
  });

  it("restores the same from the recorded JSON history, which holds no secret", async () => {
    const text = poolHistoryToJson(s.pool.history());
    await expect(text).toMatchFileSnapshot("./vectors/restore-history.json");
    const fromJson = await restoreAccount(
      await (await SeedRoot.fromMnemonic(ALICE)).account(0n, null),
      poolHistoryFromJson(text),
    );
    expect(restoredView(fromJson)).toEqual(restoredView(alice));
    expect(fromJson.sent).toEqual(alice.sent);
    for (const secret of [
      s.alice.fvk.ovk,
      s.alice.fvk.nk,
      s.alice.fvk.v,
      s.alice.fvk.int,
      C1,
      C2,
    ])
      expect(text).not.toContain(secret.toString(16));
  }, 60_000);

  it("reads through adaptor spends, public payments and module settlements, and holds its own completed notes apart", async () => {
    const history = s.pool.history();
    const unspent = alice.notes.find((n) => n.spentIn === null)!;
    const nf = await ownedNullifier(
      (await (await SeedRoot.fromMnemonic(ALICE)).account(0n, null))
        .fullViewingKey,
      history,
      unspent,
      ComplianceKeyRing.from(history.complianceKeys).byX(unspent.note.cMintX),
    );
    const extended = withPartialAndModuleActions(history);
    const last = extended.actions.flatMap((a) => a.outputs).at(-1)!;
    const word = (k: bigint) => 0x5e1fn + k;
    const own = {
      ...extended,
      actions: [
        ...extended.actions,
        {
          circuit: "adaptor" as const,
          nullifiers: [nf],
          outputs: [
            {
              kind: "self" as const,
              position: 0n,
              leafIndex: last.leafIndex + 1n,
              leaf: word(1n),
              ephX: word(2n),
              ciphertext: [3n, 4n, 5n, 6n, 7n].map(word),
            },
            {
              kind: "completed" as const,
              position: 1n,
              leafIndex: last.leafIndex + 2n,
              leaf: word(8n),
              ephX: word(9n),
              ciphertext: [10n, 11n, 12n, 13n, 14n].map(word),
              core: word(15n),
            },
          ],
          record: [word(16n), word(17n)] as [bigint, bigint],
        },
        // A posting's record last: it adds no leaf, so the restore still reads through the completed note.
        {
          circuit: "posting" as const,
          nullifiers: [],
          outputs: [],
          record: [word(18n), word(19n)] as [bigint, bigint],
        },
      ],
    };
    const adaptorAction = own.actions.length - 2;
    const [restored] = await restoreSeed(
      await SeedRoot.fromMnemonic(ALICE),
      poolHistoryFromJson(poolHistoryToJson(own)),
    );
    expect(restored.throughLeaf).toBe(last.leafIndex + 2n);
    const spender = restored.notes.find(
      (n) => n.leafIndex === unspent.leafIndex,
    )!;
    expect(spender.spentIn).toBe(adaptorAction);
    expect(
      restored.heldApart.filter((h) => h.action === adaptorAction),
    ).toEqual([
      {
        action: adaptorAction,
        position: 0n,
        leafIndex: last.leafIndex + 1n,
        d: unspent.d,
        reason: "DOES_NOT_OPEN",
      },
      {
        action: adaptorAction,
        position: 1n,
        leafIndex: last.leafIndex + 2n,
        d: unspent.d,
        reason: "PARTIAL_NOTE",
      },
    ]);
    const others = (r: RestoredAccount) =>
      restoredView({
        ...r,
        notes: r.notes.filter((n) => n.leafIndex !== unspent.leafIndex),
        heldApart: r.heldApart.filter((h) => h.action !== adaptorAction),
      });
    expect(others(restored)).toEqual(others(alice));
  }, 60_000);

  it("holds apart every output of a module settlement that spent its note, at either nullifier position", async () => {
    const pool = await SimulatedPool.create(CHAIN, C1);
    const seed = await SeedRoot.fromMnemonic(ALICE);
    const w = await LiveWallet.of(await seed.account(0n, null));
    await pool.deposit(
      w,
      await deriveAddress(w.gen, w.spending.recovery(TEST_POOL), CHAIN, 0n),
      0n,
      100n,
      ASSET,
    );
    await pool.deposit(
      w,
      await deriveAddress(w.gen, w.spending.recovery(TEST_POOL), CHAIN, 1n),
      0n,
      40n,
      ASSET,
    );
    const history = pool.history();
    const [before] = await restoreSeed(seed, history);
    const ring = ComplianceKeyRing.from(history.complianceKeys);
    const [nfA, nfB] = await Promise.all(
      before.notes.map((n) =>
        ownedNullifier(
          w.fvk,
          { chainId: CHAIN, pool: TEST_POOL },
          n,
          ring.byX(n.note.cMintX),
        ),
      ),
    );
    const last = history.actions.flatMap((a) => a.outputs).at(-1)!;
    const word = (k: bigint) => 0x5e7en + k;
    const outputs = [0n, 1n, 2n, 3n].map((p) => ({
      kind: "self" as const,
      position: p,
      leafIndex: last.leafIndex + 1n + p,
      leaf: word(10n * p + 1n),
      ephX: word(10n * p + 2n),
      ciphertext: [3n, 4n, 5n, 6n, 7n].map((k) => word(10n * p + k)),
    }));
    const stranger = 0x0de4dn;
    for (const nullifiers of [
      [nfA, stranger],
      [stranger, nfA],
      [nfA, nfB],
    ]) {
      const settled = {
        ...history,
        actions: [
          ...history.actions,
          { circuit: "settle" as const, nullifiers, outputs, record: null },
        ],
      };
      const at = settled.actions.length - 1;
      const [after] = await restoreSeed(
        seed,
        poolHistoryFromJson(poolHistoryToJson(settled)),
      );
      const spent = after.notes.filter((n) => n.spentIn === at);
      expect(spent.length).toBe(nullifiers.includes(nfB) ? 2 : 1);
      expect(after.heldApart.filter((h) => h.action === at)).toEqual(
        outputs.map((o) => ({
          action: at,
          position: o.position,
          leafIndex: o.leafIndex,
          d: spent[0].d,
          reason: "SETTLEMENT_OUTPUT",
        })),
      );
      expect(after.notes.filter((n) => n.spentIn === null).length).toBe(
        2 - spent.length,
      );
    }
  }, 60_000);

  it("restores a join whose second input it found before its first", async () => {
    const pool = await SimulatedPool.create(CHAIN, C1);
    const w = await LiveWallet.of(
      await (await SeedRoot.fromMnemonic(ALICE)).account(0n, null),
    );
    const carol = await LiveWallet.of(
      await (await SeedRoot.fromMnemonic(CAROL)).account(0n, null),
    );
    const a0 = await deriveAddress(
      w.gen,
      w.spending.recovery(TEST_POOL),
      CHAIN,
      0n,
    );
    const first = await pool.deposit(w, a0, 0n, 20n, ASSET);
    const funds = await pool.deposit(
      carol,
      await deriveAddress(
        carol.gen,
        carol.spending.recovery(TEST_POOL),
        CHAIN,
        0n,
      ),
      0n,
      100n,
      ASSET,
    );
    const { payment } = await pool.transfer(
      carol,
      funds,
      { wallet: w, to: a0 },
      30n,
      [0n, 0n],
    );
    const joined = await pool.join(w, first, w.noteAt(payment));
    const found = await restoreAccount(w.spending, pool.history());
    expect(found.notes.map((n) => [n.leafIndex, n.origin, n.spentIn])).toEqual(
      liveView(w).map((n) => [n.leafIndex, n.origin, n.spentIn]),
    );
    expect(found.notes.at(-1)?.note).toEqual(joined.note);
    expect(found.heldApart).toEqual([]);
  });

  it("misses an address past the restore window, which the issuer refuses to hand out", async () => {
    const pool = await SimulatedPool.create(CHAIN, C1);
    const w = await LiveWallet.of(
      await (await SeedRoot.fromMnemonic(ALICE)).account(0n, null),
    );
    const carol = await LiveWallet.of(
      await (await SeedRoot.fromMnemonic(CAROL)).account(0n, null),
    );
    const a3 = await issueAddress(
      w.gen,
      w.spending.recovery(TEST_POOL),
      CHAIN,
      3n,
      null,
    );
    const funds = await pool.deposit(
      carol,
      await deriveAddress(
        carol.gen,
        carol.spending.recovery(TEST_POOL),
        CHAIN,
        0n,
      ),
      0n,
      100n,
      ASSET,
    );
    const { change } = await pool.transfer(
      carol,
      funds,
      { wallet: w, to: a3 },
      10n,
      [0n, 0n],
    );
    await expect(
      issueAddress(w.gen, w.spending.recovery(TEST_POOL), CHAIN, 24n, 3n),
    ).rejects.toBeInstanceOf(ScanGapError);
    const last = await issueAddress(
      w.gen,
      w.spending.recovery(TEST_POOL),
      CHAIN,
      23n,
      3n,
    );
    await pool.transfer(carol, change, { wallet: w, to: last }, 10n, [0n, 0n]);
    const found = await restoreAccount(w.spending, pool.history());
    expect(found.notes.map((n) => n.d)).toEqual([3n, 23n]);
    const past = await deriveAddress(
      w.gen,
      w.spending.recovery(TEST_POOL),
      CHAIN,
      44n,
    );
    const pool2 = pool;
    const more = carol.unspent()[0];
    await pool2.transfer(carol, more, { wallet: null, to: past }, 10n, [
      0n,
      0n,
    ]);
    const again = await restoreAccount(w.spending, pool2.history());
    expect(again.notes.map((n) => n.d)).toEqual([3n, 23n]);
  }, 60_000);

  it("holds apart a payment whose owner carries a tag the payer planted, even with that tag offered in its memo", async () => {
    const pool = await SimulatedPool.create(CHAIN, C1);
    const w = await LiveWallet.of(
      await (await SeedRoot.fromMnemonic(ALICE)).account(0n, null),
    );
    const carol = await LiveWallet.of(
      await (await SeedRoot.fromMnemonic(CAROL)).account(0n, null),
    );
    const funds = await pool.deposit(
      carol,
      await deriveAddress(
        carol.gen,
        carol.spending.recovery(TEST_POOL),
        CHAIN,
        0n,
      ),
      0n,
      100n,
      ASSET,
    );
    const a2 = await deriveAddress(
      w.gen,
      w.spending.recovery(TEST_POOL),
      CHAIN,
      2n,
    );
    const planted = (
      await carol.spending.recoveryKey(TEST_POOL, {
        chainId: CHAIN,
        pool: TEST_POOL,
        d: 0n,
        account: null,
      })
    ).word;
    expect(planted).not.toBe(a2.address.recovery);
    const forged = { ...a2.address, recovery: planted };
    const { change } = await pool.transfer(
      carol,
      funds,
      {
        wallet: null,
        to: { ...a2, address: forged, owner: await addressOwner(forged) },
      },
      10n,
      [planted, 0n],
    );
    await pool.transfer(carol, change, { wallet: null, to: a2 }, 20n, [0n, 0n]);
    const found = await restoreAccount(w.spending, pool.history());
    expect(found.notes.map((n) => [n.d, n.note.value])).toEqual([[2n, 20n]]);
    expect(found.heldApart).toEqual([
      expect.objectContaining({ d: 2n, reason: "OWNER_NOT_THIS_ADDRESS" }),
    ]);
  }, 60_000);

  it("holds apart a change output its own spend minted under another owner tag, for a key and for an account holder", async () => {
    const pool = await SimulatedPool.create(CHAIN, C1);
    const w = await LiveWallet.of(
      await (await SeedRoot.fromMnemonic(ALICE)).account(0n, null),
    );
    const account = await pool.register(w, 0n, 7n);
    const words = w.spending.recovery(TEST_POOL);
    const a0 = await deriveAddress(w.gen, words, CHAIN, 0n);
    const a1 = await deriveAddress(w.gen, words, CHAIN, 1n, {
      accountId: account.leaf.accountId,
    });
    const keyFunds = await pool.deposit(w, a0, 0n, 100n, ASSET);
    const accountFunds = await pool.deposit(w, a1, 1n, 200n, ASSET);
    const forgedSpenders = [
      {
        ...keyFunds,
        note: {
          ...keyFunds.note,
          owner: await keyOwner(
            a0.address.authority,
            a0.address.nkX,
            a0.ownerTag + 1n,
          ),
        },
      },
      accountFunds.holder.kind === "account"
        ? {
            ...accountFunds,
            holder: {
              ...accountFunds.holder,
              ownerTag: accountFunds.holder.ownerTag + 1n,
            },
          }
        : accountFunds,
    ];
    const changes = [
      await pool.withdraw(w, keyFunds, 10n),
      await pool.withdraw(w, accountFunds, 20n),
    ];
    const history = pool.history();
    const actions = [...history.actions];
    for (const [k, forgedSpender] of forgedSpenders.entries()) {
      const i = changes[k].mintedIn;
      const action = history.actions[i];
      const row = action.outputs[0];
      const forged = await selfOutputOf(
        w.fvk,
        action.nullifiers[0],
        0n,
        forgedSpender,
        pool.compliance,
        packParents(forgedSpender.leafIndex, 0n),
        {
          assetId: forgedSpender.note.assetId,
          value: changes[k].note.value,
        },
      );
      expect(forged.output.note.owner).not.toBe(changes[k].note.owner);
      actions[i] = {
        ...action,
        outputs: [
          {
            ...row,
            leaf: forged.output.leaf,
            ephX: forged.output.ephX,
            ciphertext: forged.output.ciphertext,
          },
        ],
      };
    }
    const honest = await restoreAccount(w.spending, pool.history());
    expect(honest.heldApart).toEqual([]);
    expect(
      honest.notes.filter((n) => n.origin === "change").map((n) => n.d),
    ).toEqual([0n, 1n]);
    const found = await restoreAccount(w.spending, { ...history, actions });
    expect(found.notes.filter((n) => n.origin === "change")).toEqual([]);
    expect(found.heldApart).toEqual([
      expect.objectContaining({ d: 0n, reason: "OWNER_NOT_THIS_ADDRESS" }),
      expect.objectContaining({ d: 1n, reason: "OWNER_NOT_THIS_ADDRESS" }),
    ]);
  }, 60_000);

  it("restores both deposits two devices made on one counter of one lane", async () => {
    const pool = await SimulatedPool.create(CHAIN, C1);
    const seed = await SeedRoot.fromMnemonic(ALICE);
    const phone = await LiveWallet.of(await seed.account(0n, null));
    const tablet = await LiveWallet.of(await seed.account(0n, null));
    const a0 = await deriveAddress(
      phone.gen,
      phone.spending.recovery(TEST_POOL),
      CHAIN,
      0n,
    );
    const a1 = await deriveAddress(
      phone.gen,
      phone.spending.recovery(TEST_POOL),
      CHAIN,
      1n,
    );
    await pool.deposit(phone, a0, 0n, 100n, ASSET);
    await pool.deposit(tablet, a1, 0n, 250n, ASSET);
    const [first, second] = pool.history().actions;
    expect(first.outputs[0].ephX).toBe(second.outputs[0].ephX);
    const found = await restoreAccount(phone.spending, pool.history());
    expect(found.notes.map((n) => [n.d, n.note.value])).toEqual([
      [0n, 100n],
      [1n, 250n],
    ]);
    expect(found.heldApart).toEqual([]);
    expect(found.depositLanes).toEqual([{ lane: 0n, highestCounter: 0n }]);
    expect(found.throughLeaf).toBe(2n);
  });

  it("refuses a keystore history that does not replay from the empty root, or whose last words do not hash to its leaf", async () => {
    const history = s.pool.history();
    const events = history.keystore.events;
    const register = events.findIndex((e) => e.op === 4 && e.slot === 9n);
    const missing = {
      ...history,
      keystore: {
        ...history.keystore,
        events: events.filter((_, i) => i !== register),
      },
    };
    const spending = await (
      await SeedRoot.fromMnemonic(ALICE)
    ).account(0n, null);
    await expect(restoreAccount(spending, missing)).rejects.toThrow(
      /do not replay from the empty root/,
    );
    const cutAtTail = {
      ...history,
      keystore: { ...history.keystore, events: events.slice(0, register) },
    };
    await expect(restoreAccount(spending, cutAtTail)).rejects.toThrow(
      /do not replay from the empty root to its root at the history's last block/,
    );
    const last = events.length - 1;
    const tampered = {
      ...history,
      keystore: {
        ...history.keystore,
        events: events.map((e, i) =>
          i === last ? { ...e, pendingEta: e.pendingEta + 1n } : e,
        ),
      },
    };
    await expect(restoreAccount(spending, tampered)).rejects.toThrow(
      /do not hash to its leaf/,
    );
  });
});
