import { beforeAll, describe, expect, it } from "vitest";
import { getAddress } from "ethers";
import { deriveAddress } from "../keys/account";
import {
  generationRecoveryTable,
  KEY_LABELS,
  kdf,
  RecoveryWordMissingError,
  RecoveryWordTable,
  ScanGapError,
  SeedRoot,
  SpendingKey,
  viewingRecoveryTable,
} from "../keys";
import {
  issueAddress,
  type RestoredAccount,
  restoreAccount,
  restoreViewing,
} from "../state";
import { LiveWallet, SimulatedPool, TEST_POOL } from "./helpers/pool";

const CHAIN = 31337n;
const ASSET = 0xa11cen + CHAIN * (1n << 160n);
const SK_ROOT =
  0x1f2e3d4c5b6a79880123456789abcdef0fedcba98765432100112233445566n;
const ACCOUNT_ID = 0xacc0n;
const ALICE =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const BOB =
  "legal winner thank year wave sausage worth useful legal winner thank yellow";

const bigints = (value: unknown): bigint[] => {
  if (typeof value === "bigint") return [value];
  if (value === null || typeof value !== "object") return [];
  return Object.values(value).flatMap(bigints);
};

describe("recovery-word tables of the tiers", () => {
  let spending: SpendingKey;

  beforeAll(async () => {
    spending = await SpendingKey.derive(SK_ROOT, 0n);
  });

  it("a viewing tier's table holds every index a restore reaches, the spending key's words, and nothing past them", async () => {
    const table = await viewingRecoveryTable(spending, TEST_POOL, CHAIN, 4n, [
      ACCOUNT_ID,
    ]);
    expect(table.scope).toEqual({
      chainId: CHAIN,
      from: 0n,
      end: 25n,
      accounts: [ACCOUNT_ID],
    });
    expect(table.entries()).toHaveLength(50);
    for (const e of table.entries())
      expect(e.word).toBe(
        (
          await spending.recoveryKey(TEST_POOL, {
            chainId: CHAIN,
            d: e.d,
            account: e.accountId === null ? null : { accountId: e.accountId },
          })
        ).word,
      );
    const at = (d: bigint, accountId: bigint | null = null, chainId = CHAIN) =>
      ({
        chainId,
        d,
        account: accountId === null ? null : { accountId },
      }) as const;
    expect(table.covers(at(24n, ACCOUNT_ID))).toBe(true);
    for (const outside of [
      at(25n),
      at(3n, 0xbeefn),
      at(3n, null, CHAIN + 1n),
    ]) {
      expect(table.covers(outside)).toBe(false);
      await expect(table.recoveryWord(outside)).rejects.toBeInstanceOf(
        RecoveryWordMissingError,
      );
    }
  });

  it("a generation tier's table holds only the indexes it may issue, and its addresses are the spending key's", async () => {
    const table = await generationRecoveryTable(
      spending,
      TEST_POOL,
      CHAIN,
      4n,
      [],
    );
    expect([table.scope.from, table.scope.end]).toEqual([5n, 25n]);
    const gen = (await LiveWallet.viewing(spending.fullViewingKey)).gen;
    expect(await issueAddress(gen, table, CHAIN, 5n, 4n)).toEqual(
      await issueAddress(gen, spending.recovery(TEST_POOL), CHAIN, 5n, 4n),
    );
    await expect(
      issueAddress(gen, table, CHAIN, 3n, 4n),
    ).rejects.toBeInstanceOf(RecoveryWordMissingError);
    await expect(
      issueAddress(gen, table, CHAIN, 25n, 4n),
    ).rejects.toBeInstanceOf(ScanGapError);
  });

  it("holds no recovery secret: neither the recovery root nor any address's seed", async () => {
    const table = await viewingRecoveryTable(spending, TEST_POOL, CHAIN, null, [
      ACCOUNT_ID,
    ]);
    const accountRoot = await kdf(KEY_LABELS.ACCOUNT, [SK_ROOT, 0n]);
    const recoveryRoot = await kdf(KEY_LABELS.RECOVERY_ROOT, [accountRoot]);
    const forbidden = [SK_ROOT, accountRoot, recoveryRoot];
    for (const e of table.entries())
      forbidden.push(
        await kdf(KEY_LABELS.DIV_RECOVERY, [
          recoveryRoot,
          CHAIN,
          BigInt(TEST_POOL),
          e.d,
          e.accountId ?? 0n,
        ]),
      );
    const reachable = [
      ...bigints(table.scope),
      ...bigints(table.entries()),
      ...bigints(JSON.parse(JSON.stringify(table)) as unknown),
    ];
    for (const secret of forbidden) expect(reachable).not.toContain(secret);
  });

  it("round-trips through its JSON export and refuses a table that is not exactly its scope", async () => {
    const table = await viewingRecoveryTable(spending, TEST_POOL, CHAIN, null, [
      ACCOUNT_ID,
    ]);
    const back = RecoveryWordTable.fromJSON(JSON.stringify(table));
    expect(back.pool).toBe(table.pool);
    expect(back.scope).toEqual(table.scope);
    expect(back.entries()).toEqual(table.entries());
    const entries = table.entries();
    const from = (e: typeof entries) =>
      RecoveryWordTable.fromEntries(TEST_POOL, table.scope, e);
    expect(() => from(entries.slice(1))).toThrow(/carries 39 words for 40/);
    expect(() =>
      from([{ ...entries[0], word: 0n }, ...entries.slice(1)]),
    ).toThrow(/is zero/);
    expect(() =>
      from([{ ...entries[0], d: 20n }, ...entries.slice(1)]),
    ).toThrow(/outside its scope/);
    expect(() =>
      from([{ ...entries[0], accountId: 7n }, ...entries.slice(1)]),
    ).toThrow(/outside its scope/);
    expect(() => from([entries[1], ...entries.slice(1)])).toThrow(/twice/);
    expect(() => RecoveryWordTable.fromJSON("{")).toThrow(/not JSON/);
  });
});

describe("a viewing restore under a recovery table", () => {
  let history: ReturnType<SimulatedPool["history"]>;
  let alice: LiveWallet;
  let full: RestoredAccount;

  beforeAll(async () => {
    const pool = await SimulatedPool.create(CHAIN, 0xc0ffeen);
    alice = await LiveWallet.of(
      await (await SeedRoot.fromMnemonic(ALICE)).account(0n, null),
    );
    const bob = await LiveWallet.of(
      await (await SeedRoot.fromMnemonic(BOB)).account(0n, null),
    );
    const words = alice.spending.recovery(TEST_POOL);
    const b0 = await deriveAddress(
      bob.gen,
      bob.spending.recovery(TEST_POOL),
      CHAIN,
      0n,
    );
    const funds = await pool.deposit(bob, b0, 0n, 1_000n, ASSET);
    const first = await pool.transfer(
      bob,
      funds,
      {
        wallet: alice,
        to: await issueAddress(alice.gen, words, CHAIN, 5n, null),
      },
      100n,
      [1n, 2n],
    );
    await pool.transfer(
      bob,
      first.change,
      {
        wallet: alice,
        to: await issueAddress(alice.gen, words, CHAIN, 22n, 5n),
      },
      200n,
      [3n, 4n],
    );
    history = pool.history();
    full = await restoreAccount(alice.spending, history);
  });

  it("confirms the notes its table covers and holds a note past it apart as unconfirmed, never counted", async () => {
    const early = await viewingRecoveryTable(
      alice.spending,
      TEST_POOL,
      CHAIN,
      null,
      [],
    );
    const viewed = await restoreViewing(
      alice.fvk,
      { account: 0n, words: early, accounts: [] },
      history,
    );
    expect(viewed.notes.map((n) => [n.d, n.note.value])).toEqual([[5n, 100n]]);
    expect(viewed.heldApart.map((h) => [h.d, h.reason])).toEqual([
      [22n, "OWNER_UNCONFIRMED"],
    ]);
    expect(full.notes.map((n) => [n.d, n.note.value])).toEqual([
      [5n, 100n],
      [22n, 200n],
    ]);
    expect(full.heldApart).toEqual([]);
  });

  it("with a refilled table restores exactly what the spending key restores, keystore accounts aside", async () => {
    const refilled = await viewingRecoveryTable(
      alice.spending,
      TEST_POOL,
      CHAIN,
      22n,
      [],
    );
    const viewed = await restoreViewing(
      alice.fvk,
      { account: 0n, words: refilled, accounts: [] },
      history,
    );
    expect(viewed).toEqual({ ...full, keystoreAccounts: [] });
  });

  it("refuses words of another pool", async () => {
    await expect(
      restoreViewing(
        alice.fvk,
        {
          account: 0n,
          words: alice.spending.recovery(
            getAddress("0x00000000000000000000000000000000000000b2"),
          ),
          accounts: [],
        },
        history,
      ),
    ).rejects.toThrow(/belong to pool 0x0+[bB]2, the history to pool/);
  });
});
