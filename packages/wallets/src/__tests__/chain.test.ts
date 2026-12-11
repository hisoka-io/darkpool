import { readFileSync } from "node:fs";
import { join } from "node:path";
import { beforeAll, describe, expect, it } from "vitest";
import {
  type ChainLog,
  POOL_EVENTS,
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
} from "./helpers/chainLogs";
import { KEYSTORE_EVENTS } from "../state";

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

  it("refuses a nullifier or an output before any sender record", async () => {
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
    ).rejects.toThrow(/a nullifier at .* comes before any SenderRecord/);
  });

  it("refuses a dropped output, a missing genesis seed, a removed log and a module settlement; skips a public memo", async () => {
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
    const settle = POOL_EVENTS.encodeEventLog("ModuleSettled", [POOL, 5n, 4n]);
    await expect(
      read([
        ...logs,
        {
          address: POOL,
          blockNumber: lastBlock(logs) + 1,
          index: 0,
          removed: false,
          ...settle,
        },
      ]),
    ).rejects.toThrow(/a ModuleSettled at .*settlement module/);
    const memo = POOL_EVENTS.encodeEventLog("NewPublicMemo", [
      `0x${"33".repeat(32)}`,
      POOL,
      1n,
      0n,
      0n,
    ]);
    // Anyone may post a public memo; it writes no leaf and spends no note, so it never stops a restore.
    expect(
      await read([
        ...logs,
        {
          address: POOL,
          blockNumber: lastBlock(logs) + 1,
          index: 0,
          removed: false,
          ...memo,
        },
      ]),
    ).toEqual(recorded);
    await expect(
      readPoolHistory(logSource(logs, 1_000), {
        ...all,
        chainId: recorded.chainId + 1n,
      }),
    ).rejects.toThrow(/seeded for chain/);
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

  it("refuses a nullifier after an output of its action, a foreign genesis leaf and a bad range", async () => {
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
    // A withdraw writes record, nullifier, note; swapping the last two keeps the shape but not the order.
    const swapped = [...logs];
    [swapped[r + 1], swapped[r + 2]] = [
      { ...logs[r + 2], index: logs[r + 1].index },
      { ...logs[r + 1], index: logs[r + 2].index },
    ];
    await expect(
      readPoolHistory(logSource(swapped, 1_000), all),
    ).rejects.toThrow(/follows an output of the same action/);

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
