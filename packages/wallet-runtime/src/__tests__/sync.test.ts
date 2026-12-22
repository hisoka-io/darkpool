import { describe, expect, it } from "vitest";
import {
  type ClientHistorySource,
  type ClientState,
  HowlClient,
  poolRowsIn,
  STORED_GRID,
} from "../client/index.js";
import { MemoryStore } from "../store/memoryStore.js";
import {
  SIM_FINALITY,
  SIM_START_BLOCK,
  SIM_TOKEN,
  SimChain,
  SimNode,
} from "./fixtures/simPool.js";
import { openSimWallet } from "./fixtures/simWallet.js";

/** Where the rows a sync at `block` keeps end: on the grid, at or below the finalized block. */
const storedThrough = (block: number): number =>
  Math.floor((block - SIM_FINALITY + 1) / STORED_GRID) * STORED_GRID - 1;

const values = (s: ClientState): bigint[] =>
  HowlClient.unspent(s).map((n) => n.note.value);

const ranges = (node: SimNode): [number, number][] =>
  node.seen
    .filter((r) => r.method === "eth_getLogs")
    .map((r) => {
      const f = r.params[0] as { fromBlock: string; toBlock: string };
      return [Number(f.fromBlock), Number(f.toBlock)];
    });

const dropLast = (method: string, answer: unknown): unknown =>
  method === "eth_getLogs" ? (answer as unknown[]).slice(0, -2) : undefined;

/** A pool where this wallet shielded 100 and three other people shielded after it. */
async function shieldedPool(): Promise<{ chain: SimChain }> {
  const chain = await SimChain.start();
  const { client } = await openSimWallet(chain);
  await client.deposit(SIM_TOKEN, 100n);
  await chain.foreignDeposit(3);
  chain.mine(2_100);
  return { chain };
}

describe("sync keeps what it read", () => {
  it("asks only for the tail the second time, also in a new session, and restores the same wallet", async () => {
    const { chain } = await shieldedPool();
    const store = new MemoryStore();
    const first = await openSimWallet(chain, { store });
    const full = await first.client.sync();
    expect(ranges(first.reads)).toEqual([[SIM_START_BLOCK, chain.head]]);
    await chain.foreignDeposit(1);
    chain.mine(5);
    const second = await openSimWallet(chain, { store });
    const tail = await second.client.sync();
    expect(ranges(second.reads)).toEqual([
      [storedThrough(full.block) + 1, chain.head],
    ]);
    const fresh = await (await openSimWallet(chain)).client.sync();
    expect(tail.restored).toEqual(fresh.restored);
    expect(tail.history).toEqual(fresh.history);
    expect(values(tail)).toEqual([100n]);
  });

  it("a new visitor with a file of older rows asks for the rest alone; a wrong file costs a full read and no more", async () => {
    const { chain } = await shieldedPool();
    const store = new MemoryStore();
    const full = await (await openSimWallet(chain, { store })).client.sync();
    const rows = poolRowsIn(store.rows);
    expect(rows.length).toBeGreaterThan(1);
    expect(rows.every(([key]) => key.startsWith("logs."))).toBe(true);
    await chain.foreignDeposit(1);
    const visitor = await openSimWallet(chain, {
      rows: () => Promise.resolve(rows),
    });
    expect(values(await visitor.client.sync())).toEqual([100n]);
    expect(ranges(visitor.reads)).toEqual([
      [storedThrough(full.block) + 1, chain.head],
    ]);
    const short = rows.map(
      ([key, value]) =>
        [
          key,
          key.endsWith(".0")
            ? JSON.stringify((JSON.parse(value) as unknown[]).slice(0, -2))
            : value,
        ] as const,
    );
    const misled = await openSimWallet(chain, {
      rows: () => Promise.resolve(short),
    });
    expect(values(await misled.client.sync())).toEqual([100n]);
    expect(ranges(misled.reads).at(-1)).toEqual([SIM_START_BLOCK, chain.head]);
    const without = await openSimWallet(chain, {
      rows: () => Promise.reject(new Error("HTTP 404")),
    });
    expect(values(await without.client.sync())).toEqual([100n]);
  });

  it("reads the chain alone when its stored rows are damaged, and stores them anew", async () => {
    const { chain } = await shieldedPool();
    const store = new MemoryStore();
    await (await openSimWallet(chain, { store })).client.sync();
    for (const [key] of poolRowsIn(store.rows)) {
      const whole = [...store.rows.keys()].find((k) => k.endsWith(key));
      store.rows.set(whole ?? "", "AAAA");
    }
    const { client, reads } = await openSimWallet(chain, { store });
    expect(values(await client.sync())).toEqual([100n]);
    await client.sync();
    await client.sync();
    expect(ranges(reads).at(-1)?.[0]).toBeGreaterThan(SIM_START_BLOCK);
  });

  it("asks by contract address alone, never by a topic", async () => {
    const { chain } = await shieldedPool();
    const { client, reads } = await openSimWallet(chain);
    await client.sync();
    for (const r of reads.seen.filter((q) => q.method === "eth_getLogs"))
      expect(Object.keys(r.params[0] as object).sort()).toEqual([
        "address",
        "fromBlock",
        "toBlock",
      ]);
  });

  it("refuses a node that leaves off the newest rows, and stores none of them", async () => {
    const { chain } = await shieldedPool();
    const store = new MemoryStore();
    const { client, reads } = await openSimWallet(chain, { store });
    reads.fault = { rewrite: dropLast };
    await expect(client.sync()).rejects.toMatchObject({
      code: "NODE_INCOMPLETE",
    });
    expect([...store.rows.keys()].filter((k) => k.includes(".logs."))).toEqual(
      [],
    );
    reads.fault = {};
    expect(values(await client.sync())).toEqual([100n]);
  });

  it("goes to the spare when the first node drops rows, is busy, has pruned its past or is away", async () => {
    const { chain } = await shieldedPool();
    const busy = (message: string) => ({
      refuse: (method: string) =>
        method === "eth_getLogs" ? new Error(message) : null,
    });
    for (const fault of [
      { rewrite: dropLast },
      busy("429 Too Many Requests"),
      busy("pruned history unavailable"),
      { refuse: () => new Error("connection refused") },
    ]) {
      const spare = new SimNode(chain);
      const { client, reads } = await openSimWallet(chain, { spare });
      reads.fault = fault;
      expect(values(await client.sync())).toEqual([100n]);
      expect(spare.count("eth_getLogs")).toBeGreaterThan(0);
      const asked = reads.count("eth_getLogs");
      await client.sync();
      expect(reads.count("eth_getLogs")).toBe(asked);
    }
  });

  it("goes to the spare when the first node never answers, after the time the caller sets", async () => {
    const { chain } = await shieldedPool();
    const silent = new SimNode(chain);
    silent._send = () => new Promise(() => undefined);
    const { client, lines } = await openSimWallet(chain, {
      provider: silent,
      spare: new SimNode(chain),
      nodeTimeoutMs: 50,
    });
    expect(values(await client.sync())).toEqual([100n]);
    expect(lines.join()).toMatch(/no answer within 50 ms/);
  });

  it("halves the range for a node that refuses its width, and stays there", async () => {
    const { chain } = await shieldedPool();
    const { client, reads } = await openSimWallet(chain, { logSpan: 80 });
    reads.fault = {
      refuse: (method, params) => {
        if (method !== "eth_getLogs") return null;
        const f = params[0] as { fromBlock: string; toBlock: string };
        return Number(f.toBlock) - Number(f.fromBlock) + 1 > 30
          ? new Error("exceed maximum block range: 30")
          : null;
      },
    };
    expect(values(await client.sync())).toEqual([100n]);
    const widths = ranges(reads).map(([a, b]) => b - a + 1);
    expect(widths.slice(0, 3)).toEqual([80, 40, 20]);
    expect(Math.max(...widths.slice(2))).toBe(20);
  });
});

describe("a history source beside the plain logs", () => {
  const source = (
    node: SimNode,
    fault: (logs: readonly unknown[]) => readonly unknown[] = (l) => l,
    behind = 0,
  ): ClientHistorySource => ({
    read: async ({ build, restore }) => {
      const block = node.chain.head - behind;
      const history = await build(
        {
          getLogs: async (f) =>
            fault(await node.getLogs(f)) as Awaited<
              ReturnType<SimNode["getLogs"]>
            >,
        },
        block,
      );
      return { history, restored: await restore(history), block };
    },
  });

  it("gives the same wallet from the same rows, with no log call to the read node", async () => {
    const { chain } = await shieldedPool();
    const { client, reads } = await openSimWallet(chain);
    const plain = await client.sync();
    const asked = reads.count("eth_getLogs");
    const served = await client.sync(source(new SimNode(chain)));
    expect(served.servedBy).toBe("raven");
    expect(served.servedReason).toBeUndefined();
    expect(served.restored).toEqual(plain.restored);
    expect(reads.count("eth_getLogs")).toBe(asked);
    const trailing = source(new SimNode(chain), undefined, 3);
    expect((await client.sync(trailing)).servedBy).toBe("raven");
  });

  it("ends on plain logs, with the reason and the same balance, when it throws, drops rows or trails the wallet", async () => {
    const { chain } = await shieldedPool();
    const cases: [ClientHistorySource, RegExp][] = [
      [
        { read: () => Promise.reject(new Error("the server is asleep")) },
        /the server is asleep/,
      ],
      [
        source(new SimNode(chain), (l) => l.slice(0, -2)),
        /leaf count at block \d+ is 4 from the log rows and 5 on chain/,
      ],
      [
        {
          read: async (ask) => {
            const read = await source(new SimNode(chain)).read(ask);
            return { ...read, block: read.block - 1 };
          },
        },
        /did not check/,
      ],
      [
        source(new SimNode(chain), undefined, 17),
        /it stops at block \d+, and the chain is past block \d+/,
      ],
    ];
    for (const [bad, reason] of cases) {
      const { client } = await openSimWallet(chain, { history: bad });
      const state = await client.sync();
      expect(state.servedBy).toBe("logs");
      expect(state.servedReason).toMatch(reason);
      expect(values(state)).toEqual([100n]);
    }
  });

  it("reads the chain's values once for a source that builds as its rows fill in", async () => {
    const { chain } = await shieldedPool();
    const { client, reads } = await openSimWallet(chain);
    const node = new SimNode(chain);
    const filling: ClientHistorySource = {
      read: async (ask) => {
        await expect(
          source(node, (l) => l.slice(0, -2)).read(ask),
        ).rejects.toMatchObject({ code: "NODE_INCOMPLETE" });
        return source(node).read(ask);
      },
    };
    reads.seen.length = 0;
    expect((await client.sync(filling)).servedBy).toBe("raven");
    // getNextLeafIndex, latestCheckpoint, currentRoot and complianceKey once each, then spendContext.
    expect(reads.count("eth_call")).toBe(5);
  });
});
