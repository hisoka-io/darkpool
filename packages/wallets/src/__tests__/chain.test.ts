import { readFileSync } from "node:fs";
import { join } from "node:path";
import { beforeAll, describe, expect, it } from "vitest";
import {
  type ChainLog,
  MODULE_EVENTS,
  POOL_EVENTS,
  POOL_PASSIVE_EVENTS,
  type PoolHistory,
  poolHistoryFromJson,
  poolHistoryToJson,
  PoolHistoryError,
  readPoolHistory,
} from "../state";
import {
  historyLogs,
  KEYSTORE_BLOCK,
  keystoreRootOf,
  logSource,
  POOL,
  POOL_BLOCK,
  SETTLEMENT_MODULE,
  withPartialAndModuleActions,
} from "./helpers/chainLogs";
import { LiveWallet, SimulatedPool, TEST_POOL } from "./helpers/pool";
import { deriveAddress } from "../keys/account";
import { SeedRoot } from "../keys";
import { KEYSTORE_EVENTS } from "../state";
import { getAddress, Interface } from "ethers";
import { EMPTY_ROOT } from "../keystore/constants";

const recorded = poolHistoryFromJson(
  readFileSync(join(__dirname, "vectors", "restore-history.json"), "utf8"),
);

function range(history: PoolHistory, toBlock: number, maxBlockSpan = 4) {
  return {
    chainId: history.chainId,
    pool: POOL,
    keystore: history.keystore.address,
    fromBlock: POOL_BLOCK,
    keystoreFromBlock: KEYSTORE_BLOCK,
    toBlock,
    keystoreRoot: keystoreRootOf(history),
    maxBlockSpan,
  };
}

const lastBlock = (logs: readonly ChainLog[]) =>
  Math.max(...logs.map((l) => l.blockNumber));

describe("pool history from chain logs", () => {
  let logs: ChainLog[];

  beforeAll(async () => {
    logs = await historyLogs(recorded);
  });

  it("reads back the recorded restore history exactly, over capped log ranges", async () => {
    const source = logSource(logs, 4);
    const read = await readPoolHistory(
      source,
      range(recorded, lastBlock(logs)),
    );
    expect(read).toEqual(recorded);
    expect(source.calls).toBe(Math.ceil(lastBlock(logs) / 4));
  });

  it("reads logs a provider returns out of order in log order", async () => {
    const shuffled = [...logs].reverse();
    const read = await readPoolHistory(
      logSource(shuffled, 1_000),
      range(recorded, lastBlock(logs), 1_000),
    );
    expect(read).toEqual(recorded);
  });

  it("refuses an output before any sender record, and a nullifier there that no settlement closes", async () => {
    const all = range(recorded, lastBlock(logs), 1_000);
    const firstRecord = logs.findIndex(
      (l) => POOL_EVENTS.parseLog(l)?.name === "SenderRecord",
    );
    await expect(
      readPoolHistory(
        logSource(
          logs.filter((_, i) => i !== firstRecord),
          1_000,
        ),
        all,
      ),
    ).rejects.toThrow(
      /a note at block \d+ log \d+ comes before any SenderRecord/,
    );
    const nullifier = {
      address: POOL,
      blockNumber: logs[firstRecord].blockNumber,
      index: 0,
      removed: false,
      ...POOL_EVENTS.encodeEventLog("NullifierSpent", [`0x${"11".repeat(32)}`]),
    };
    await expect(
      readPoolHistory(
        logSource(
          [
            ...logs.slice(0, firstRecord),
            nullifier,
            ...logs
              .slice(firstRecord)
              .map((l) => ({ ...l, index: l.index + 1 })),
          ],
          1_000,
        ),
        all,
      ),
    ).rejects.toThrow(
      /settlement rows from .* end at .* without a ModuleSettled/,
    );
  });

  it("refuses a dropped output, a missing genesis seed and a removed log", async () => {
    const at = (name: string) =>
      logs.findIndex((l) => POOL_EVENTS.parseLog(l)?.name === name);
    const all = range(recorded, lastBlock(logs), 1_000);
    const read = (l: readonly ChainLog[]) =>
      readPoolHistory(logSource(l, 1_000), {
        ...all,
        toBlock: lastBlock(l),
      });
    const firstNote = at("NewNote");
    await expect(read(logs.filter((_, i) => i !== firstNote))).rejects.toThrow(
      PoolHistoryError,
    );
    const genesis = at("GenesisSeeded");
    await expect(read(logs.filter((_, i) => i !== genesis))).rejects.toThrow(
      /no GenesisSeeded/,
    );
    await expect(
      read(logs.map((l, i) => (i === firstNote ? { ...l, removed: true } : l))),
    ).rejects.toThrow(/reorganisation/);
    await expect(
      readPoolHistory(logSource(logs, 1_000), {
        ...all,
        chainId: recorded.chainId + 1n,
      }),
    ).rejects.toThrow(/seeded for chain/);
  });

  it("reads adaptor spends with their postings, completed public payments and module settlements exactly", async () => {
    const extended = withPartialAndModuleActions(recorded);
    const all = await historyLogs(extended);
    const read = await readPoolHistory(
      logSource(all, 4),
      range(extended, lastBlock(all)),
    );
    expect(read).toEqual(extended);
    expect(
      read.actions.slice(recorded.actions.length).map((a) => a.circuit),
    ).toEqual([
      "posting",
      "posting",
      "adaptor",
      "publicPayment",
      "settle",
      "posting",
      "settle",
    ]);
  });

  it("decodes public-payer escrows and refunds, which write no leaf and spend no note, and refuses an unknown pool event", async () => {
    const escrow = `0x${"22".repeat(32)}`;
    const leaf = `0x${"33".repeat(32)}`;
    const rows = [
      POOL_EVENTS.encodeEventLog("PostingPaid", [
        escrow,
        leaf,
        `0x${"44".repeat(32)}`,
        1n,
        5n,
        1n,
        POOL,
        9n,
      ]),
      POOL_EVENTS.encodeEventLog("PostingRefunded", [escrow, leaf, POOL, 5n]),
      POOL_PASSIVE_EVENTS.encodeEventLog("Paused", [POOL]),
    ].map((e, index) => ({
      address: POOL,
      blockNumber: lastBlock(logs) + 1,
      index,
      removed: false,
      ...e,
    }));
    const all = [...logs, ...rows];
    expect(
      await readPoolHistory(
        logSource(all, 1_000),
        range(recorded, lastBlock(all), 1_000),
      ),
    ).toEqual(recorded);

    const stale = new Interface([
      "event PostingRefunded(bytes32 indexed leaf, address refundTo, uint256 value)",
    ]).encodeEventLog("PostingRefunded", [leaf, POOL, 5n]);
    const unknown = [
      ...logs,
      {
        address: POOL,
        blockNumber: lastBlock(logs) + 1,
        index: 0,
        removed: false,
        ...stale,
      },
    ];
    await expect(
      readPoolHistory(
        logSource(unknown, 1_000),
        range(recorded, lastBlock(unknown), 1_000),
      ),
    ).rejects.toThrow(/an event this reader does not know/);
  });

  it("refuses a completion that does not follow its note, a settlement whose count differs and one cut short", async () => {
    const extended = withPartialAndModuleActions(recorded);
    const all = await historyLogs(extended);
    const read = (l: readonly ChainLog[]) =>
      readPoolHistory(
        logSource(l, 1_000),
        range(extended, lastBlock(l), 1_000),
      );
    const name = (l: ChainLog) => POOL_EVENTS.parseLog(l)?.name;
    const completedAt = all.findIndex((l) => name(l) === "NoteCompleted");
    const moved = [...all];
    [moved[completedAt - 1], moved[completedAt]] = [
      { ...moved[completedAt], index: moved[completedAt - 1].index },
      { ...moved[completedAt - 1], index: moved[completedAt].index },
    ];
    await expect(read(moved)).rejects.toThrow(/does not follow that leaf/);

    const settled = all.findIndex((l) => name(l) === "ModuleSettled");
    const parsed = POOL_EVENTS.parseLog(all[settled])!;
    const wrongCount = [...all];
    wrongCount[settled] = {
      ...all[settled],
      ...POOL_EVENTS.encodeEventLog("ModuleSettled", [
        parsed.args.controller,
        parsed.args.firstLeafIndex,
        parsed.args.outputCount + 1n,
      ]),
    };
    await expect(read(wrongCount)).rejects.toThrow(/names 5 notes/);

    await expect(read(all.slice(0, settled))).rejects.toThrow(
      /end without a ModuleSettled; read past/,
    );
    await expect(read(all.filter((_, i) => i !== settled))).rejects.toThrow(
      /end at .* without a ModuleSettled/,
    );
  });

  it("refuses an action whose rows match no note circuit", async () => {
    const records = logs
      .map((l, i) =>
        POOL_EVENTS.parseLog(l)?.name === "SenderRecord" ? i : -1,
      )
      .filter((i) => i >= 0);
    // Without the second action's record its rows join the first action's.
    await expect(
      readPoolHistory(
        logSource(
          logs.filter((_, i) => i !== records[1]),
          1_000,
        ),
        range(recorded, lastBlock(logs), 1_000),
      ),
    ).rejects.toThrow(/which no note circuit does|follows an output/);
  });

  it("refuses a nullifier after an output that no settlement closes, a foreign genesis leaf and a bad range", async () => {
    const all = range(recorded, lastBlock(logs), 1_000);
    const firstWithdraw = recorded.actions.findIndex(
      (a) => a.circuit === "withdraw",
    );
    const records = logs
      .map((l, i) =>
        POOL_EVENTS.parseLog(l)?.name === "SenderRecord" ? i : -1,
      )
      .filter((i) => i >= 0);
    const r = records[firstWithdraw];
    // A withdraw writes record, nullifier, note; a nullifier after an output can only open a module settlement, and
    // no ModuleSettled closes it.
    const swapped = [...logs];
    [swapped[r + 1], swapped[r + 2]] = [
      { ...logs[r + 2], index: logs[r + 1].index },
      { ...logs[r + 1], index: logs[r + 2].index },
    ];
    await expect(
      readPoolHistory(logSource(swapped, 1_000), all),
    ).rejects.toThrow(/end at .* without a ModuleSettled/);

    const genesis = logs.findIndex(
      (l) => POOL_EVENTS.parseLog(l)?.name === "GenesisSeeded",
    );
    const forged = [...logs];
    forged[genesis] = {
      ...logs[genesis],
      ...POOL_EVENTS.encodeEventLog("GenesisSeeded", [
        recorded.chainId,
        `0x${"22".repeat(32)}`,
      ]),
    };
    await expect(
      readPoolHistory(logSource(forged, 1_000), all),
    ).rejects.toThrow(/is not the genesis leaf of chain/);
    await expect(
      readPoolHistory(logSource(logs, 1_000), { ...all, maxBlockSpan: 0 }),
    ).rejects.toThrow(/maxBlockSpan 0/);
    await expect(
      readPoolHistory(logSource(logs, 1_000), { ...all, toBlock: 0 }),
    ).rejects.toThrow(/is before fromBlock/);
    await expect(
      readPoolHistory(logSource(logs, 1_000), {
        ...all,
        keystoreFromBlock: POOL_BLOCK + 1,
      }),
    ).rejects.toThrow(/cannot initialise before its keystore exists/);
  });

  it("reads the keystore from its own deployment and refuses keystore events that do not replay to its root", async () => {
    const all = range(recorded, lastBlock(logs), 1_000);
    expect(recorded.keystore.events.length).toBeGreaterThan(2);
    await expect(
      readPoolHistory(logSource(logs, 1_000), {
        ...all,
        keystoreFromBlock: POOL_BLOCK,
      }),
    ).rejects.toThrow(/events are missing/);
    const leafEvents = logs
      .map((l, i) =>
        KEYSTORE_EVENTS.parseLog(l)?.name === "LeafWritten" ? i : -1,
      )
      .filter((i) => i >= 0);
    for (const dropped of [leafEvents[0], leafEvents[1], leafEvents.at(-1)])
      await expect(
        readPoolHistory(
          logSource(
            logs.filter((_, i) => i !== dropped),
            1_000,
          ),
          all,
        ),
      ).rejects.toThrow(/emitted root|events are missing/);
    await expect(
      readPoolHistory(logSource(logs, 1_000), {
        ...all,
        keystoreRoot: all.keystoreRoot + 1n,
      }),
    ).rejects.toThrow(/events are missing/);
  });

  it("ignores logs another contract emits, even when a provider returns them", async () => {
    const foreign: ChainLog = {
      address: "0x00000000000000000000000000000000000000f0",
      blockNumber: 1,
      index: 99,
      removed: false,
      ...POOL_EVENTS.encodeEventLog("SenderRecord", [1n, 2n]),
    };
    const unfiltered = {
      async getLogs(f: { fromBlock: number; toBlock: number }) {
        return [foreign, ...logs].filter(
          (l) => l.blockNumber >= f.fromBlock && l.blockNumber <= f.toBlock,
        );
      },
    };
    expect(
      await readPoolHistory(unfiltered, range(recorded, lastBlock(logs))),
    ).toEqual(recorded);
  });

  it("refuses a reinitialization, after which spends may read a keystore this reader does not, and reads an adoption only with the adopted keystore's root", async () => {
    const next = lastBlock(logs) + 1;
    const at = (index: number, name: string, args: unknown[]): ChainLog => ({
      address: POOL,
      blockNumber: next,
      index,
      removed: false,
      ...POOL_EVENTS.encodeEventLog(name, args),
    });
    const read = (extra: ChainLog[]) =>
      readPoolHistory(
        logSource([...logs, ...extra], 1_000),
        range(recorded, next, 1_000),
      );
    expect(await read([at(0, "Initialized", [1n])])).toEqual(recorded);
    await expect(
      read([
        at(0, "KeystoreAdopted", [
          "0x00000000000000000000000000000000000000f5",
        ]),
      ]),
    ).rejects.toThrow(
      /adopted keystore 0x0{38}[fF]5; pass failoverKeystoreRoot/,
    );
    await expect(read([at(0, "Initialized", [3n])])).rejects.toThrow(
      /the pool reinitialized to version 3 at block \d+ log 0/,
    );
  });

  it("reads a keystore failover only with the successor's root to check its events against", async () => {
    const successor = "0x00000000000000000000000000000000000000f5";
    const failover: ChainLog = {
      address: POOL,
      blockNumber: lastBlock(logs) + 1,
      index: 0,
      removed: false,
      ...POOL_EVENTS.encodeEventLog("KeystoreFailover", [successor, 99n]),
    };
    const all = range(recorded, lastBlock(logs) + 1, 1_000);
    await expect(
      readPoolHistory(logSource([...logs, failover], 1_000), all),
    ).rejects.toThrow(
      /the pool failed over to or adopted keystore 0x0{38}[fF]5; pass failoverKeystoreRoot/,
    );
    const read = await readPoolHistory(logSource([...logs, failover], 1_000), {
      ...all,
      failoverKeystoreRoot: async () => EMPTY_ROOT,
    });
    expect(read.failoverKeystores).toEqual([
      {
        address: getAddress(successor),
        until: [99n],
        seededFrom: null,
        root: EMPTY_ROOT,
        events: [],
      },
    ]);
    await expect(
      readPoolHistory(logSource([...logs, failover], 1_000), {
        ...all,
        failoverKeystoreRoot: async () => EMPTY_ROOT + 1n,
      }),
    ).rejects.toThrow(
      /failover or adopted keystore 0x0{38}[fF]5 does not replay, so this reader stops; on chain, notes a key owns spend with no keystore and are unaffected/,
    );
  });
});

describe("a settlement module's own logs", () => {
  const CHAIN = 31337n;
  const ASSET = 0xa11cen + CHAIN * (1n << 160n);
  const WANT = 0xb0b0n + CHAIN * (1n << 160n);

  async function settled(): Promise<PoolHistory> {
    const pool = await SimulatedPool.create(CHAIN, 0xc0ffeen);
    const w = await LiveWallet.of(
      await (
        await SeedRoot.fromMnemonic(
          "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        )
      ).account(0n, null),
    );
    const words = w.spending.recovery(TEST_POOL);
    const give = await pool.deposit(
      w,
      await deriveAddress(w.gen, words, CHAIN, 0n),
      0n,
      100n,
      ASSET,
    );
    const want = await pool.deposit(
      w,
      await deriveAddress(w.gen, words, CHAIN, 1n),
      0n,
      100n,
      WANT,
    );
    await pool.settle({
      taker: { w, input: give },
      maker: { w, input: want },
      give: 10n,
      received: 20n,
      takerFee: 1n,
      makerFee: 2n,
      solver: {
        wallet: null,
        to: await deriveAddress(w.gen, words, CHAIN, 2n),
      },
    });
    return pool.history();
  }

  const moduleName = (l: ChainLog) =>
    getAddress(l.address) === SETTLEMENT_MODULE
      ? (MODULE_EVENTS.parseLog(l)?.name ?? "?")
      : null;

  it("carries the party records with the settlement and turns each named note into a fee row", async () => {
    const history = await settled();
    const logs = await historyLogs(history);
    const read = await readPoolHistory(
      logSource(logs, 1_000),
      range(history, lastBlock(logs), 1_000),
    );
    expect(read).toEqual({ ...history, pool: POOL });
    const settle = read.actions.at(-1)!;
    expect(settle.moduleRecords).toEqual(history.actions.at(-1)!.moduleRecords);
    expect(settle.outputs.filter((o) => o.kind === "fee")).toHaveLength(2);
  });

  it("refuses a module log it does not know, a record no settlement follows, and a fee event for no note of the settlement", async () => {
    const history = await settled();
    const logs = await historyLogs(history);
    const all = range(history, lastBlock(logs) + 1, 1_000);
    const unknown = new Interface(["event Swept(uint256 amount)"]);
    const extra = (encoded: { topics: string[]; data: string }): ChainLog => ({
      address: SETTLEMENT_MODULE,
      blockNumber: lastBlock(logs) + 1,
      index: 0,
      removed: false,
      ...encoded,
    });
    await expect(
      readPoolHistory(
        logSource(
          [...logs, extra(unknown.encodeEventLog("Swept", [1n]))],
          1_000,
        ),
        all,
      ),
    ).rejects.toThrow(/an event this reader does not know/);
    await expect(
      readPoolHistory(
        logSource(
          [
            ...logs,
            extra(MODULE_EVENTS.encodeEventLog("SenderRecord", [1n, 2n])),
          ],
          1_000,
        ),
        all,
      ),
    ).rejects.toThrow(/followed by no settlement/);
    const feeAt = logs.findIndex((l) => moduleName(l) === "SolverFeeNote");
    const forged = logs.map((l, i) =>
      i === feeAt
        ? {
            ...l,
            ...MODULE_EVENTS.encodeEventLog("SolverFeeNote", [
              7n,
              `0x${"11".repeat(32)}`,
              8n,
            ]),
          }
        : l,
    );
    await expect(
      readPoolHistory(logSource(forged, 1_000), all),
    ).rejects.toThrow(/no plain note of the last settlement/);
  });

  it("refuses module records on an action that is no settlement", async () => {
    const history = await settled();
    const first = history.actions[0];
    expect(() =>
      poolHistoryFromJson(
        poolHistoryToJson({
          ...history,
          actions: [
            { ...first, moduleRecords: [[1n, 2n]] },
            ...history.actions.slice(1),
          ],
        }),
      ),
    ).toThrow(/only a module settlement does/);
  });
});
