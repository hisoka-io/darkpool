import { readFileSync } from "node:fs";
import { join } from "node:path";
import { beforeAll, describe, expect, it } from "vitest";
import {
  type ChainLog,
  POOL_EVENTS,
  POOL_PASSIVE_EVENTS,
  type PoolHistory,
  poolHistoryFromJson,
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
  withPartialAndModuleActions,
} from "./helpers/chainLogs";
import { KEYSTORE_EVENTS } from "../state";
import { Interface } from "ethers";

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

  it("refuses a keystore adoption and a reinitialization, after which spends may read a keystore this reader does not", async () => {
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
      /a KeystoreAdopted of 0x0{38}[fF]5 at block \d+ log 0: spends read that keystore from then on/,
    );
    await expect(read([at(0, "Initialized", [3n])])).rejects.toThrow(
      /the pool reinitialized to version 3 at block \d+ log 0/,
    );
  });

  it("refuses a keystore failover, after which spends read a keystore this reader does not", async () => {
    const successor = "0x00000000000000000000000000000000000000f5";
    const failover: ChainLog = {
      address: POOL,
      blockNumber: lastBlock(logs) + 1,
      index: 0,
      removed: false,
      ...POOL_EVENTS.encodeEventLog("KeystoreFailover", [successor, 99n]),
    };
    await expect(
      readPoolHistory(logSource([...logs, failover], 1_000), {
        ...range(recorded, lastBlock(logs) + 1, 1_000),
      }),
    ).rejects.toThrow(
      /a KeystoreFailover to 0x0{38}[fF]5 at block \d+ log 0: spends read that keystore until 99/,
    );
  });
});
