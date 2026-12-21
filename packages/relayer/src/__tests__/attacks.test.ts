import { mkdirSync, rmdirSync } from "node:fs";
import { join } from "node:path";
import { getAddress, ZeroHash } from "ethers";
import { afterEach, describe, expect, it } from "vitest";
import { serve } from "../http.js";
import { broadcast, RpcError } from "../rpc.js";
import {
  CHECKPOINT,
  DAY,
  HOUR,
  POOL,
  removeTempDirs,
  setUp,
  withdraw,
  word,
} from "./fakeChain.js";
import { closeServers, rpcServer } from "./servers.js";

afterEach(async () => {
  await closeServers();
  removeTempDirs();
});

const PAYEE = getAddress(`0x${word(1_006).slice(-40)}`);
const MINUTE = 60_000;

describe("a visitor cannot make the relayer pay for transactions that revert", () => {
  it.each([
    ["0x6080", false],
    [`0xef0100${"11".repeat(20)}`, true],
    ["0x", true],
  ])(
    "a payee whose code is %s: lands %s",
    async (code: string, lands: boolean) => {
      const { chain, relayer } = setUp();
      chain.code.set(PAYEE, code);
      const landing = relayer.submit(withdraw(1));
      if (lands) await expect(landing).resolves.toMatch(/^0x/);
      else
        await expect(landing).rejects.toMatchObject({
          error: "payee-is-a-contract",
        });
      expect(chain.taken).toHaveLength(lands ? 1 : 0);
    },
  );

  it("a withdraw that asks its payee to accept something is turned down", async () => {
    const { relayer } = setUp();
    const { data } = withdraw(1);
    // The head holds the places of the proof and the statement, four words of context, then the intent.
    const at = 10 + 6 * 64;
    expect(data.slice(at, at + 64)).toBe(ZeroHash.slice(2));
    const asks = `${data.slice(0, at)}${"77".repeat(32)}${data.slice(at + 64)}`;
    expect(asks).not.toBe(data);
    await expect(
      relayer.submit({ to: POOL, data: asks }),
    ).rejects.toMatchObject({ error: "payee-is-a-contract" });
  });

  it.each([
    [119n, false],
    [125n, true],
  ])(
    "a proof that ends in %i s: lands %s",
    async (left: bigint, lands: boolean) => {
      const { chain, relayer } = setUp();
      const expiry = BigInt(chain.time / 1000) + left;
      const landing = relayer.submit(withdraw(1, { context: { expiry } }));
      if (lands) await expect(landing).resolves.toMatch(/^0x/);
      else
        await expect(landing).rejects.toMatchObject({ error: "ends-too-soon" });
    },
  );

  it("a note that reverted twice is left to its owner, also after a restart", async () => {
    const { chain, relayer, restart } = setUp();
    for (const proof of ["0x01", "0x02"]) {
      await relayer.submit(withdraw(1, { proof }));
      chain.mine("0x0");
      await relayer.tend();
    }
    for (const r of [relayer, restart().relayer])
      await expect(
        r.submit(withdraw(1, { proof: "0x03" })),
      ).rejects.toMatchObject({ error: "reverted-twice" });
    await expect(relayer.submit(withdraw(2))).resolves.toMatch(/^0x/);
    expect(chain.taken).toHaveLength(3);
  });
});

describe("a visitor cannot fill the disk", () => {
  it("other proofs for a landed note leave the record as it is", async () => {
    const { chain, relayer, stateFile } = setUp();
    const txHash = await relayer.submit(withdraw(1));
    chain.mine();
    await relayer.tend();
    const size = stateFile().length;
    for (let i = 0; i < 1_200; i++)
      expect(
        await relayer.submit(
          withdraw(1, { proof: `0x${(i + 1).toString(16).padStart(8, "0")}` }),
        ),
      ).toBe(txHash);
    expect(stateFile()).toHaveLength(size);
  });
});

describe("one note, one transaction", () => {
  it("a server that took it and then answered an error is not a refusal", async () => {
    const { chain } = setUp();
    const server = await rpcServer((_, [raw]) => {
      void chain.broadcast(raw);
      return { error: { code: -32002, message: "request timed out" } };
    });
    const { relayer: live } = setUp(
      {},
      { broadcast: (raw) => broadcast([server.url], raw) },
    );
    const first = await live.submit(withdraw(1));
    expect(await live.submit(withdraw(1))).toBe(first);
    expect(new Set(chain.taken.map((tx) => tx.hash))).toEqual(new Set([first]));
  });
});

describe("a disk that takes no more", () => {
  it("lands nothing it told was not sent, says it is paused, and goes on once there is room", async () => {
    const { chain, config, relayer, restart } = setUp();
    const landed = await relayer.submit(withdraw(1));
    const inTheWay = join(config.stateDir, "state.json.new");
    mkdirSync(inTheWay);
    await expect(relayer.submit(withdraw(2))).rejects.toMatchObject({
      error: "trouble",
    });
    await expect(relayer.drip({ address: PAYEE })).rejects.toMatchObject({
      error: "paused",
    });
    expect((await relayer.info()).paused).toContain("record");
    chain.time += 31_000;
    await relayer.tend().catch(() => undefined);
    expect(new Set(chain.taken.map((tx) => tx.hash))).toEqual(
      new Set([landed]),
    );
    expect(await restart().relayer.submit(withdraw(1))).toBe(landed);

    rmdirSync(inTheWay);
    await relayer.tend();
    expect((await relayer.info()).paused).toBeNull();
    await expect(relayer.submit(withdraw(2))).resolves.toMatch(/^0x/);
    await expect(relayer.drip({ address: PAYEE })).resolves.toHaveLength(2);
    expect(new Set(chain.taken.map((tx) => tx.nonce))).toEqual(
      new Set([0, 1, 2, 3]),
    );
  });

  it("an address whose gift could not be written down can ask again", async () => {
    const { chain, config, relayer } = setUp();
    const inTheWay = join(config.stateDir, "state.json.new");
    mkdirSync(inTheWay);
    await expect(relayer.drip({ address: PAYEE })).rejects.toBeDefined();
    expect(chain.taken).toEqual([]);
    rmdirSync(inTheWay);
    await relayer.tend();
    await expect(relayer.drip({ address: PAYEE })).resolves.toHaveLength(2);
  });

  it("a refused transaction it cannot forget stays on its way, and is told so", async () => {
    const { chain, config, relayer } = setUp();
    chain.refuses = new RpcError(-32000, "nonce too low");
    chain.onBroadcast = () =>
      mkdirSync(join(config.stateDir, "state.json.new"));
    const txHash = await relayer.submit(withdraw(1));
    expect(await relayer.status(txHash)).toMatchObject({ state: "pending" });
  });
});

describe("it gets going again by itself", () => {
  it("after a dropped block the same transaction goes out again and lands", async () => {
    const { chain, relayer } = setUp();
    const txHash = await relayer.submit(withdraw(1));
    chain.mine();
    expect((await relayer.status(txHash)).state).toBe("included");
    chain.dropBlock();
    chain.taken.length = 0;
    chain.time += 121_000;
    await relayer.tend();
    expect((await relayer.status(txHash)).state).toBe("pending");
    await relayer.tend();
    expect(chain.taken.map((tx) => tx.hash)).toEqual([txHash]);
    chain.mine();
    expect((await relayer.status(txHash)).state).toBe("included");
  });

  it("a landed transaction is looked up once more and its bytes then go", async () => {
    const { chain, relayer, store } = setUp();
    await relayer.submit(withdraw(1));
    chain.mine();
    await relayer.tend();
    expect(store.fresh()).toHaveLength(1);
    chain.time += 121_000;
    chain.down = true;
    await relayer.tend().catch(() => undefined);
    expect(store.fresh()).toHaveLength(1);
    chain.down = false;
    await relayer.tend();
    expect(store.fresh()).toHaveLength(0);
  });

  it("a checkpoint whose nonce went to another leaves the way free after ten minutes", async () => {
    const { chain, relayer, store } = setUp();
    chain.leaves = 5n;
    await relayer.tend();
    expect(store.pending().map((s) => s.kind)).toEqual(["upkeep"]);
    chain.mine();
    chain.hide = true;
    chain.saved = 4n;
    chain.time += 9 * MINUTE;
    await relayer.tend();
    expect(chain.taken.filter((tx) => tx.nonce === 1)).toHaveLength(0);
    chain.time += 2 * MINUTE;
    await relayer.tend();
    await relayer.tend();
    expect(chain.taken.at(-1)).toMatchObject({
      nonce: 1,
      data: CHECKPOINT.data,
    });
  });

  it("a transaction no server takes for an hour stops blocking the ones behind it", async () => {
    const { chain, restart } = setUp();
    let stuck = true;
    const real = chain.broadcast;
    Object.assign(chain, {
      broadcast: async (raw: string) => {
        if (!stuck) await real(raw);
      },
    });
    const { relayer, store } = restart();
    await relayer.submit(withdraw(1));
    chain.time += 59 * MINUTE;
    await relayer.tend();
    expect(store.pending()).toHaveLength(1);
    chain.time += 2 * MINUTE;
    await relayer.tend();
    expect(store.pending()).toHaveLength(0);
    stuck = false;
    await relayer.submit(withdraw(2));
    expect(chain.taken.map((tx) => tx.nonce)).toEqual([0]);
  });

  it("two old transactions given up at different times leave no nonce used twice", async () => {
    const { chain, restart } = setUp();
    let stuck = true;
    const real = chain.broadcast;
    Object.assign(chain, {
      broadcast: async (raw: string) => {
        if (!stuck) await real(raw);
      },
    });
    const { relayer } = restart();
    await relayer.submit(withdraw(1));
    chain.time += 30 * MINUTE;
    await relayer.submit(withdraw(2));
    chain.time += 31 * MINUTE;
    await relayer.tend();
    stuck = false;
    await relayer.submit(withdraw(3));
    await relayer.submit(withdraw(4));
    chain.time += MINUTE;
    await relayer.tend();
    const nonces = new Map(chain.taken.map((tx) => [tx.hash, tx.nonce]));
    expect([...nonces.values()].sort()).toEqual([0, 1, 2]);
  });

  it("the record survives a week of service", async () => {
    const { chain, relayer, store } = setUp();
    for (let day = 0; day < 9; day++) {
      await relayer.submit(withdraw(day + 1));
      chain.mine();
      await relayer.tend();
      chain.time += DAY;
      await relayer.tend();
    }
    expect(store.pending()).toHaveLength(0);
    expect(store.spendsSince(chain.time - 24 * HOUR - 1)).toBe(1);
  });
});

it("slow and idle connections have an end", () => {
  const { relayer } = setUp();
  const server = serve(relayer);
  expect(server.requestTimeout).toBe(20_000);
  expect(server.headersTimeout).toBe(5_000);
  expect(server.maxConnections).toBe(512);
});
