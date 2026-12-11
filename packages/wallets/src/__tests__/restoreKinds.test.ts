import { describe, expect, it } from "vitest";
import { deriveAddress } from "../keys/account";
import { SeedRoot } from "../keys";
import {
  poolHistoryFromJson,
  poolHistoryToJson,
  type RestoredAccount,
  restoreAccount,
} from "../state";
import { LiveWallet, SimulatedPool, TEST_POOL } from "./helpers/pool";

// One wallet, one pool, one note kind per test: each kind the wallet can hold is rebuilt from the seed and the
// pool's public history alone (no PSS, no saved state), with its origin, owner, holder and spend.

const ALICE =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const CAROL =
  "letter advice cage absurd amount doctor acoustic avoid letter advice cage above";
const CHAIN = 31337n;
const ASSET = 0xa11cen + CHAIN * (1n << 160n);
const OTHER_ASSET = 0xb0b0n + CHAIN * (1n << 160n);
const C1 = 0xc0ffeen;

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

  it("a public payment into a payee posting on a lane counter, at an address with no other note", async () => {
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
    expect(found.depositLanes).toEqual([{ lane: 1n, highestCounter: 3n }]);
    expect(found.nextAddress).toBe(6n);
    expect(paid.note.value).toBe(900n);
    expect(late.d).toBe(5n);
  }, 60_000);
});
