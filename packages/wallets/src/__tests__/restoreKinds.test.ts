import { describe, expect, it } from "vitest";
import { deriveAddress } from "../keys/account";
import { SeedRoot, viewingRecoveryTable } from "../keys";
import {
  poolHistoryFromJson,
  poolHistoryToJson,
  type RestoredAccount,
  restoreAccount,
  restoreViewing,
} from "../state";
import { LiveWallet, SimulatedPool, TEST_POOL } from "./helpers/pool";
import {
  historyLogs,
  KEYSTORE_BLOCK,
  logSource,
  POOL,
  POOL_BLOCK,
} from "./helpers/chainLogs";
import { readPoolHistory, viewTransaction } from "../state";
import { exportTransaction } from "../keys";
import {
  adaptorPostingOutput,
  OutputError,
  payeePostingOutput,
} from "../tx/outputs";
import { SCAN_GAP, ScanGapError } from "../keys/scan";

// One wallet, one pool, one note kind per test: each kind the wallet can hold is rebuilt from the seed and the
// pool's public history alone (no PSS, no saved state), with its origin, owner, holder and spend.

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
const OTHER_POOL = "0x00000000000000000000000000000000000000b2";

async function wallet(phrase: string): Promise<LiveWallet> {
  return LiveWallet.of(
    await (await SeedRoot.fromMnemonic(phrase)).account(0n, null),
  );
}

function view(notes: RestoredAccount["notes"] | LiveWallet["notes"]) {
  return [...(Array.isArray(notes) ? notes : notes.values())]
    .map((n) => ({
      leafIndex: n.leafIndex,
      note: n.note,
      d: n.d,
      nkX: n.nkX,
      holder: n.holder,
      origin: n.origin,
      mintedIn: n.mintedIn,
      spentIn: n.spentIn,
    }))
    .sort((a, b) => (a.leafIndex < b.leafIndex ? -1 : 1));
}

async function restored(
  w: LiveWallet,
  pool: SimulatedPool,
): Promise<RestoredAccount> {
  return restoreAccount(
    w.spending,
    poolHistoryFromJson(poolHistoryToJson(pool.history())),
  );
}

describe("seed-only restore of every note kind", () => {
  it("an adaptor spend's completed notes, every core the pool completed, under the spend's posting ephemerals", async () => {
    const pool = await SimulatedPool.create(CHAIN, C1);
    const w = await wallet(ALICE);
    const a0 = await deriveAddress(
      w.gen,
      w.spending.recovery(TEST_POOL),
      CHAIN,
      0n,
    );
    const funds = await pool.deposit(w, a0, 0n, 1_000n, ASSET);
    const { completed } = await pool.adaptorSpend(w, funds, 600n, a0, [
      { assetId: OTHER_ASSET, value: 0n },
      { assetId: OTHER_ASSET, value: 777n },
      { assetId: ASSET, value: 5n },
    ]);
    expect(completed.map((n) => n.note.value)).toEqual([777n, 5n]);
    const found = await restored(w, pool);
    expect(found.heldApart).toEqual([]);
    expect(view(found.notes)).toEqual(view(w.notes));
    expect(
      found.notes
        .filter((n) => n.origin === "completed")
        .map((n) => n.leafIndex),
    ).toEqual(completed.map((n) => n.leafIndex));
  }, 60_000);

  it("an adaptor completion on an account address, owned by the address and spendable from the restore", async () => {
    const pool = await SimulatedPool.create(CHAIN, C1);
    const w = await wallet(ALICE);
    const slot = 7n;
    const account = await pool.register(w, 0n, slot);
    const a1 = await deriveAddress(
      w.gen,
      w.spending.recovery(TEST_POOL),
      CHAIN,
      1n,
      { accountId: account.leaf.accountId },
    );
    const funds = await pool.deposit(w, a1, 0n, 300n, ASSET);
    const { completed } = await pool.adaptorSpend(w, funds, 300n, a1, [
      { assetId: OTHER_ASSET, value: 42n },
    ]);
    const found = await restored(w, pool);
    expect(found.heldApart).toEqual([]);
    expect(view(found.notes)).toEqual(view(w.notes));
    const note = found.notes.find(
      (n) => n.leafIndex === completed[0].leafIndex,
    )!;
    expect(note.holder).toEqual(completed[0].holder);
    expect(note.note.owner).toBe(a1.owner);
    const next = await pool.withdraw(w, w.noteAt(note.leafIndex), 2n);
    expect((await restored(w, pool)).notes.at(-1)?.note).toEqual(next.note);
  }, 60_000);

  it("an adaptor posting to any address but the spender's own is refused before it is proved", async () => {
    const pool = await SimulatedPool.create(CHAIN, C1);
    const w = await wallet(ALICE);
    const account = await pool.register(w, 0n, 7n);
    const words = w.spending.recovery(TEST_POOL);
    const a0 = await deriveAddress(w.gen, words, CHAIN, 0n);
    const funds = await pool.deposit(w, a0, 0n, 300n, ASSET);
    const other = [
      await deriveAddress(w.gen, words, CHAIN, 1n),
      await deriveAddress(w.gen, words, CHAIN, 0n, {
        accountId: account.leaf.accountId,
      }),
      await deriveAddress(w.gen, w.spending.recovery(OTHER_POOL), CHAIN, 0n),
    ];
    for (const to of other)
      await expect(
        adaptorPostingOutput(w.fvk, 1n, 0n, funds, to, pool.compliance),
      ).rejects.toThrow(OutputError);
    const own = await adaptorPostingOutput(
      w.fvk,
      1n,
      0n,
      funds,
      a0,
      pool.compliance,
    );
    expect(own.output.note.owner).toBe(a0.owner);
  }, 60_000);

  it("a public payment into a payee posting on a posting lane counter, at an address with no other note", async () => {
    const pool = await SimulatedPool.create(CHAIN, C1);
    const w = await wallet(ALICE);
    const carol = await wallet(CAROL);
    const words = w.spending.recovery(TEST_POOL);
    await pool.deposit(
      carol,
      await deriveAddress(
        carol.gen,
        carol.spending.recovery(TEST_POOL),
        CHAIN,
        0n,
      ),
      0n,
      50n,
      ASSET,
    );
    await pool.deposit(
      w,
      await deriveAddress(w.gen, words, CHAIN, 0n),
      1n,
      10n,
      ASSET,
    );
    const a4 = await deriveAddress(w.gen, words, CHAIN, 4n);
    const paid = await pool.publicPayment(w, a4, 1n, OTHER_ASSET, 900n);
    await pool.failedDeposit(w, 1n);
    const late = await pool.publicPayment(
      w,
      await deriveAddress(w.gen, words, CHAIN, 5n),
      1n,
      ASSET,
      3n,
    );
    const found = await restored(w, pool);
    expect(found.heldApart).toEqual([]);
    expect(view(found.notes)).toEqual(view(w.notes));
    expect(found.notes.filter((n) => n.origin === "completed")).toHaveLength(2);
    expect(found.depositLanes).toEqual([{ lane: 1n, highestCounter: 0n }]);
    expect(found.postingLanes).toEqual([{ lane: 1n, highestCounter: 1n }]);
    expect(found.nextAddress).toBe(6n);
    expect(paid.note.value).toBe(900n);
    expect(late.d).toBe(5n);
  }, 60_000);

  it("unpaid payment requests hold back no deposit, and a posting paid after unpaid ones is restored", async () => {
    const pool = await SimulatedPool.create(CHAIN, C1);
    const w = await wallet(ALICE);
    const words = w.spending.recovery(TEST_POOL);
    const a0 = await deriveAddress(w.gen, words, CHAIN, 0n);
    const unpaid = [];
    for (let i = 0n; i < SCAN_GAP.postingCounter; i++)
      unpaid.push(await w.postingLane(0n).reserve());
    await expect(w.postingLane(0n).reserve()).rejects.toThrow(ScanGapError);
    const funds = await pool.deposit(w, a0, 0n, 10n, ASSET);
    const deposit = await w.lane(1n).reserve();
    await expect(
      payeePostingOutput(w.fvk, deposit, a0, pool.compliance),
    ).rejects.toThrow(/takes a posting lane's counter, not a deposit lane's/);
    await expect(w.lane(1n).landed(unpaid[0])).rejects.toThrow(
      /a posting reservation landed on a deposit lane/,
    );
    for (let i = 0n; i < SCAN_GAP.postingCounter - 1n; i++)
      await w.postingLane(1n).reserve();
    const paid = await pool.publicPayment(
      w,
      await deriveAddress(w.gen, words, CHAIN, 1n),
      1n,
      OTHER_ASSET,
      70n,
    );
    const found = await restored(w, pool);
    expect(found.heldApart).toEqual([]);
    expect(view(found.notes)).toEqual(view(w.notes));
    expect(found.notes.map((n) => n.leafIndex)).toEqual([
      funds.leafIndex,
      paid.leafIndex,
    ]);
    expect(found.depositLanes).toEqual([{ lane: 0n, highestCounter: 0n }]);
    expect(found.postingLanes).toEqual([
      { lane: 1n, highestCounter: SCAN_GAP.postingCounter - 1n },
    ]);
  }, 60_000);

  async function swapSetup(opts: { makerAccount?: boolean } = {}) {
    const pool = await SimulatedPool.create(CHAIN, C1);
    const alice = await wallet(ALICE);
    const bob = await wallet(BOB);
    const carol = await wallet(CAROL);
    const words = (w: LiveWallet) => w.spending.recovery(TEST_POOL);
    const takerNote = await pool.deposit(
      alice,
      await deriveAddress(alice.gen, words(alice), CHAIN, 0n),
      0n,
      1_000n,
      ASSET,
    );
    let makerTo = await deriveAddress(bob.gen, words(bob), CHAIN, 0n);
    if (opts.makerAccount === true) {
      const account = await pool.register(bob, 0n, 9n);
      makerTo = await deriveAddress(bob.gen, words(bob), CHAIN, 0n, {
        accountId: account.leaf.accountId,
      });
    }
    const makerNote = await pool.deposit(bob, makerTo, 0n, 5_000n, OTHER_ASSET);
    const solverTo = await deriveAddress(carol.gen, words(carol), CHAIN, 2n);
    return { pool, alice, bob, carol, takerNote, makerNote, solverTo };
  }

  // Read back through the chain reader, so the module's records and fee events are what the restore sees.
  async function throughChain(pool: SimulatedPool) {
    const history = pool.history();
    const logs = await historyLogs(history);
    return readPoolHistory(logSource(logs, 1_000), {
      chainId: history.chainId,
      pool: POOL,
      keystore: history.keystore.address,
      fromBlock: POOL_BLOCK,
      keystoreFromBlock: KEYSTORE_BLOCK,
      toBlock: Math.max(...logs.map((l) => l.blockNumber)),
      keystoreRoot: history.keystore.root,
      maxBlockSpan: 1_000,
    });
  }

  it("a party refuses to mint its settlement fee to a solver address of another pool", async () => {
    const s = await swapSetup();
    const elsewhere = await deriveAddress(
      s.carol.gen,
      s.carol.spending.recovery("0x00000000000000000000000000000000000000b2"),
      CHAIN,
      2n,
    );
    await expect(
      s.pool.settle({
        taker: { w: s.alice, input: s.takerNote },
        maker: { w: s.bob, input: s.makerNote },
        give: 400n,
        received: 2_000n,
        takerFee: 4n,
        makerFee: 20n,
        solver: { wallet: s.carol, to: elsewhere },
      }),
    ).rejects.toThrow(/ask the payee for an address on this pool/);
  });

  it("a settlement's taker and maker notes, each from its own nullifier, and each party's sent fee", async () => {
    const s = await swapSetup();
    const settled = await s.pool.settle({
      taker: { w: s.alice, input: s.takerNote },
      maker: { w: s.bob, input: s.makerNote },
      give: 400n,
      received: 2_000n,
      takerFee: 4n,
      makerFee: 20n,
      solver: { wallet: s.carol, to: s.solverTo },
    });
    const history = await throughChain(s.pool);
    expect(history.actions[settled.action].moduleRecords).toHaveLength(2);
    expect(history.actions[settled.action].outputs.map((o) => o.kind)).toEqual([
      "self",
      "self",
      "fee",
      "self",
      "self",
      "fee",
    ]);
    for (const [w, mine, fee] of [
      [s.alice, settled.taker, 4n],
      [s.bob, settled.maker, 20n],
    ] as const) {
      const found = await restoreAccount(w.spending, history);
      expect(found.heldApart).toEqual([]);
      expect(view(found.notes)).toEqual(view(w.notes));
      expect(
        found.notes
          .filter((n) => n.origin === "settlement")
          .map((n) => n.leafIndex),
      ).toEqual(mine.map((n) => n.leafIndex));
      expect(
        found.sent.map((x) => [
          x.leafIndex,
          x.payeeViewX,
          x.opened.note.value,
          x.opened.note.owner,
        ]),
      ).toEqual([
        [w.sent[0].leafIndex, s.solverTo.address.viewX, fee, s.solverTo.owner],
      ]);
    }
  }, 60_000);

  it("the submitter gives the maker's side first: each party restores its own notes and fee under its own nullifier, and its transaction export opens its three notes and none of the other's", async () => {
    const s = await swapSetup();
    const settled = await s.pool.settle({
      taker: { w: s.alice, input: s.takerNote },
      maker: { w: s.bob, input: s.makerNote },
      give: 400n,
      received: 2_000n,
      takerFee: 4n,
      makerFee: 20n,
      solver: { wallet: s.carol, to: s.solverTo },
      makerFirst: true,
    });
    const history = await throughChain(s.pool);
    const action = history.actions[settled.action];
    const first = action.outputs[0].leafIndex;
    expect(action.moduleRecords).toHaveLength(2);
    // The maker's change, received and fee, then the taker's.
    expect(settled.maker.map((n) => n.leafIndex)).toEqual([first, first + 1n]);
    expect(settled.taker.map((n) => n.leafIndex)).toEqual([
      first + 3n,
      first + 4n,
    ]);
    for (const [w, mine, fee, party] of [
      [s.alice, settled.taker, 4n, 1],
      [s.bob, settled.maker, 20n, 0],
    ] as const) {
      const found = await restoreAccount(w.spending, history);
      expect(found.heldApart).toEqual([]);
      expect(view(found.notes)).toEqual(view(w.notes));
      expect(
        found.notes
          .filter((n) => n.origin === "settlement")
          .map((n) => n.leafIndex),
      ).toEqual(mine.map((n) => n.leafIndex));
      const feeLeaf = first + BigInt(3 * party + 2);
      expect(
        found.sent.map((x) => [
          x.leafIndex,
          x.position,
          x.payeeViewX,
          x.opened.note.value,
        ]),
      ).toEqual([[feeLeaf, 2n, s.solverTo.address.viewX, fee]]);

      const viewed = await viewTransaction(
        await exportTransaction(w.fvk, {
          chainId: CHAIN,
          pool: TEST_POOL,
          anchor: action.nullifiers[party],
          payees: found.sent.map((x) => ({
            position: x.position,
            payeeViewX: x.payeeViewX,
          })),
        }),
        history,
      );
      expect(viewed.heldApart).toEqual([]);
      expect(
        viewed.notes.map((n) => [n.leafIndex, n.position, n.note.value]),
      ).toEqual([
        [mine[0].leafIndex, 0n, mine[0].note.value],
        [mine[1].leafIndex, 1n, mine[1].note.value],
        [feeLeaf, 2n, fee],
      ]);

      // An export that names no payee shows that the party minted a third note.
      const unnamed = await viewTransaction(
        await exportTransaction(w.fvk, {
          chainId: CHAIN,
          pool: TEST_POOL,
          anchor: action.nullifiers[party],
          payees: [],
        }),
        history,
      );
      expect(unnamed.notes.map((n) => n.leafIndex)).toEqual(
        mine.map((n) => n.leafIndex),
      );
      expect(unnamed.heldApart).toEqual([
        {
          action: settled.action,
          position: 2n,
          leafIndex: feeLeaf,
          d: null,
          reason: "DOES_NOT_OPEN",
        },
      ]);
    }
    const solver = await restoreAccount(s.carol.spending, history);
    expect(solver.heldApart).toEqual([]);
    expect(solver.notes.map((n) => [n.note.value, n.origin])).toEqual([
      [20n, "received"],
      [4n, "received"],
    ]);
  }, 60_000);

  for (const makerFirst of [false, true])
    it(`a viewing table that stops before the swap's address holds the party's three notes and none of the other's (${makerFirst ? "maker" : "taker"} first)`, async () => {
      const s = await swapSetup();
      const words = s.alice.spending.recovery(TEST_POOL);
      const table = await viewingRecoveryTable(
        s.alice.spending,
        TEST_POOL,
        CHAIN,
        null,
        [],
      );
      // A note at address 5 keeps the scan going past the table's end.
      await s.pool.deposit(
        s.alice,
        await deriveAddress(s.alice.gen, words, CHAIN, 5n),
        0n,
        100n,
        ASSET,
      );
      const swapIn = await s.pool.deposit(
        s.alice,
        await deriveAddress(
          s.alice.gen,
          words,
          CHAIN,
          BigInt(table.scope.end) + 2n,
        ),
        0n,
        900n,
        ASSET,
      );
      const settled = await s.pool.settle({
        taker: { w: s.alice, input: swapIn },
        maker: { w: s.bob, input: s.makerNote },
        give: 400n,
        received: 2_000n,
        takerFee: 4n,
        makerFee: 20n,
        solver: { wallet: s.carol, to: s.solverTo },
        makerFirst,
      });
      const viewed = await restoreViewing(
        s.alice.fvk,
        { account: 0n, words: table, accounts: [] },
        s.pool.history(),
      );
      const change = settled.taker[0].leafIndex;
      expect(
        viewed.heldApart
          .filter((h) => h.action === settled.action)
          .map((h) => [h.leafIndex, h.reason]),
      ).toEqual([
        [change, "OWNER_UNCONFIRMED"],
        [change + 1n, "OWNER_UNCONFIRMED"],
        [change + 2n, "UNCONFIRMED_SPEND_OUTPUT"],
      ]);
    }, 60_000);

  it("a side another tool built hides nothing of the wallet's own side in the same settlement, and a fee whose record is missing is held", async () => {
    const pool = await SimulatedPool.create(CHAIN, C1);
    const w = await wallet(ALICE);
    const carol = await wallet(CAROL);
    const words = w.spending.recovery(TEST_POOL);
    const give = await pool.deposit(
      w,
      await deriveAddress(w.gen, words, CHAIN, 0n),
      0n,
      1_000n,
      ASSET,
    );
    const want = await pool.deposit(
      w,
      await deriveAddress(w.gen, words, CHAIN, 1n),
      0n,
      3_000n,
      OTHER_ASSET,
    );
    const { action, taker, maker } = await pool.settle({
      taker: { w, input: give },
      maker: { w, input: want },
      give: 300n,
      received: 900n,
      takerFee: 3n,
      makerFee: 9n,
      solver: {
        wallet: null,
        to: await deriveAddress(
          carol.gen,
          carol.spending.recovery(TEST_POOL),
          CHAIN,
          2n,
        ),
      },
    });
    const history = pool.history();
    const settle = history.actions[action];
    const altered = (over: Partial<typeof settle>) => ({
      ...history,
      actions: history.actions.map((a, i) =>
        i === action ? { ...a, ...over } : a,
      ),
    });
    const held = (r: RestoredAccount) =>
      r.heldApart.map((h) => [h.leafIndex, h.reason]);
    const settledLeaves = (r: RestoredAccount) =>
      r.notes.filter((n) => n.origin === "settlement").map((n) => n.leafIndex);

    // The first side's notes under ephemerals this seed never derived.
    const foreign = await restoreAccount(
      w.spending,
      altered({
        outputs: settle.outputs.map((o, k) =>
          k < 3 ? { ...o, ephX: carol.fvk.AK.x + BigInt(k) } : o,
        ),
        moduleRecords: settle.moduleRecords?.slice(1),
      }),
    );
    expect(settledLeaves(foreign)).toEqual(maker.map((n) => n.leafIndex));
    expect(foreign.sent.map((x) => x.opened.note.value)).toEqual([9n]);
    const first = settle.outputs[0].leafIndex;
    expect(held(foreign)).toEqual(
      [first, first + 1n, first + 2n].map((l) => [l, "SETTLEMENT_OUTPUT"]),
    );

    const unrecorded = await restoreAccount(
      w.spending,
      altered({ moduleRecords: settle.moduleRecords?.slice(1) }),
    );
    expect(settledLeaves(unrecorded)).toEqual(
      [...taker, ...maker].map((n) => n.leafIndex),
    );
    expect(held(unrecorded)).toEqual([[first + 2n, "DOES_NOT_OPEN"]]);
  }, 60_000);

  it("the solver's fee notes, found under its address's tag through the module's fee events", async () => {
    const s = await swapSetup();
    await s.pool.settle({
      taker: { w: s.alice, input: s.takerNote },
      maker: { w: s.bob, input: s.makerNote },
      give: 400n,
      received: 2_000n,
      takerFee: 4n,
      makerFee: 20n,
      solver: { wallet: s.carol, to: s.solverTo },
    });
    const found = await restoreAccount(
      s.carol.spending,
      await throughChain(s.pool),
    );
    expect(found.heldApart).toEqual([]);
    expect(view(found.notes)).toEqual(view(s.carol.notes));
    expect(found.notes.map((n) => [n.d, n.note.value, n.origin])).toEqual([
      [2n, 4n, "received"],
      [2n, 20n, "received"],
    ]);
    expect(found.nextAddress).toBe(3n);
  }, 60_000);

  it("one wallet that is taker, maker and solver restores every note of the settlement once", async () => {
    const pool = await SimulatedPool.create(CHAIN, C1);
    const w = await wallet(ALICE);
    const words = w.spending.recovery(TEST_POOL);
    const a0 = await deriveAddress(w.gen, words, CHAIN, 0n);
    const a1 = await deriveAddress(w.gen, words, CHAIN, 1n);
    const give = await pool.deposit(w, a0, 0n, 1_000n, ASSET);
    const want = await pool.deposit(w, a1, 0n, 3_000n, OTHER_ASSET);
    await pool.settle({
      taker: { w, input: give },
      maker: { w, input: want },
      give: 300n,
      received: 900n,
      takerFee: 3n,
      makerFee: 9n,
      solver: { wallet: w, to: await deriveAddress(w.gen, words, CHAIN, 3n) },
    });
    const found = await restoreAccount(w.spending, await throughChain(pool));
    expect(found.heldApart).toEqual([]);
    expect(view(found.notes)).toEqual(view(w.notes));
    expect(found.notes.filter((n) => n.origin === "settlement")).toHaveLength(
      4,
    );
    expect(found.notes.filter((n) => n.origin === "received")).toHaveLength(2);
    expect(found.sent.map((x) => x.opened.note.value)).toEqual([3n, 9n]);
  }, 60_000);

  it("a maker on a keystore account restores its settlement notes under their seed-derived blinds and spends one", async () => {
    const s = await swapSetup({ makerAccount: true });
    const settled = await s.pool.settle({
      taker: { w: s.alice, input: s.takerNote },
      maker: { w: s.bob, input: s.makerNote },
      give: 400n,
      received: 2_000n,
      takerFee: 0n,
      makerFee: 0n,
      solver: { wallet: null, to: s.solverTo },
    });
    const found = await restoreAccount(
      s.bob.spending,
      await throughChain(s.pool),
    );
    expect(found.heldApart).toEqual([]);
    expect(view(found.notes)).toEqual(view(s.bob.notes));
    const change = settled.maker[0];
    expect(change.holder.kind).toBe("account");
    const next = await s.pool.withdraw(
      s.bob,
      s.bob.noteAt(change.leafIndex),
      1n,
    );
    expect(
      (
        await restoreAccount(s.bob.spending, await throughChain(s.pool))
      ).notes.at(-1)?.note,
    ).toEqual(next.note);
  }, 60_000);
});
