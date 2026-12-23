import { readFileSync } from "node:fs";
import { join } from "node:path";
import { keccak256 } from "ethers";
import { afterEach, describe, expect, it, vi } from "vitest";
import { broadcast, RpcError } from "../rpc.js";
import {
  ALICE,
  CHECKPOINT,
  DAY,
  GWEI,
  POOL,
  poolData,
  removeTempDirs,
  setUp,
  withdraw,
  word,
} from "./fakeChain.js";
import { closeServers, rpcServer } from "./servers.js";

afterEach(async () => {
  vi.restoreAllMocks();
  await closeServers();
  removeTempDirs();
});

const refused = (error: string) => expect.objectContaining({ error });

describe("landing a spend", () => {
  it("returns the hash before the transaction lands", async () => {
    const { chain, relayer } = setUp();
    const call = withdraw(1);
    const txHash = await relayer.submit(call);
    expect(chain.taken).toHaveLength(1);
    const [tx] = chain.taken;
    expect(tx).toMatchObject({
      hash: txHash,
      from: relayer.address,
      to: POOL,
      data: call.data,
      value: 0n,
      chainId: 11_155_111n,
      // Ten times the base fee and the tip: what the day's books count for it.
      maxFeePerGas: GWEI / 10n + 10_000_000n,
    });
    expect(await relayer.status(txHash)).toEqual({ state: "pending", txHash });
  });

  it("signs for the chain it was set to, and names it", async () => {
    const { chain, relayer } = setUp({ chainId: 31_337n });
    await relayer.submit(withdraw(1));
    expect(chain.taken[0]?.chainId).toBe(31_337n);
    expect((await relayer.info()).chainId).toBe(31_337);
  });

  it("writes a transaction down before it leaves the machine", async () => {
    const { chain, config, relayer } = setUp();
    let onDisk = "";
    chain.onBroadcast = () =>
      (onDisk = readFileSync(join(config.stateDir, "state.json"), "utf8"));
    const txHash = await relayer.submit(withdraw(1));
    expect(JSON.parse(onDisk).sent[txHash].state).toBe("pending");
  });

  it("gives the pool's error name and sends nothing when the pool refuses", async () => {
    const { chain, relayer, store } = setUp();
    chain.poolError = "NullifierAlreadySpent";
    await expect(relayer.submit(withdraw(1))).rejects.toEqual(
      refused("NullifierAlreadySpent"),
    );
    expect(chain.taken).toEqual([]);
    expect(store.weiSince(0)).toBe(0n);
  });

  it("says the pool refuses when the revert has no name", async () => {
    const { chain, relayer } = setUp();
    chain.poolError = "0xdeadbeef";
    await expect(relayer.submit(withdraw(1))).rejects.toMatchObject({
      error: "refused-by-pool",
      httpStatus: 422,
    });
    expect(chain.taken).toEqual([]);
  });

  it.each([
    [2n, 10_000_000n],
    [50_000_000n, 50_000_000n],
    [GWEI, 100_000_000n],
  ])(
    "tips within bounds: a server's %i becomes %i",
    async (asked: bigint, paid: bigint) => {
      const { chain, relayer } = setUp();
      chain.tip = asked;
      await relayer.submit(withdraw(1));
      expect(chain.taken[0]?.maxPriorityFeePerGas).toBe(paid);
    },
  );

  it("answers trouble, not a pool error, when no server answers", async () => {
    const { chain, relayer } = setUp();
    chain.down = true;
    await expect(relayer.submit(withdraw(1))).rejects.toMatchObject({
      error: "trouble",
      httpStatus: 503,
    });
    chain.down = false;
    await expect(relayer.submit(withdraw(1))).resolves.toMatch(/^0x/);
  });

  it("is busy past its number of simulations and takes calls again after", async () => {
    const { chain, relayer } = setUp();
    let open = () => {};
    chain.gate = new Promise((done) => (open = done));
    const calls = Array.from({ length: 60 }, (_, i) =>
      relayer.submit(withdraw(i + 1)).then(
        () => "sent",
        (cause) => cause.error,
      ),
    );
    open();
    const answers = await Promise.all(calls);
    expect(new Set(answers)).toEqual(new Set(["sent", "busy"]));
    await expect(relayer.submit(withdraw(99))).resolves.toMatch(/^0x/);
  });
});

describe("the same note twice", () => {
  it("one after the other: the same hash, signed once", async () => {
    const { chain, relayer, wallet } = setUp();
    const sign = vi.spyOn(wallet, "signTransaction");
    const first = await relayer.submit(withdraw(1));
    expect(await relayer.submit(withdraw(1))).toBe(first);
    chain.mine();
    await relayer.tend();
    expect(await relayer.submit(withdraw(1))).toBe(first);
    expect(sign).toHaveBeenCalledTimes(1);
  });

  it("at the same time: the same hash, signed once", async () => {
    const { chain, relayer, wallet } = setUp();
    const sign = vi.spyOn(wallet, "signTransaction");
    const hashes = await Promise.all([
      relayer.submit(withdraw(1)),
      relayer.submit(withdraw(1)),
      relayer.submit(withdraw(1, { proof: "0x5678" })),
    ]);
    expect(new Set(hashes).size).toBe(1);
    expect(sign).toHaveBeenCalledTimes(1);
    expect(chain.taken).toHaveLength(1);
  });

  it("in another proof: the same hash, signed once", async () => {
    const { chain, relayer } = setUp();
    const first = await relayer.submit(withdraw(1));
    expect(await relayer.submit(withdraw(1, { proof: "0x5678" }))).toBe(first);
    expect(chain.taken).toHaveLength(1);
  });

  it.each([
    [2, 1],
    [1, 2],
  ])(
    "beside another note, as %i and %i: never the hash of a call that did something else",
    async (one: number, two: number) => {
      const { chain, relayer } = setUp();
      await relayer.submit(withdraw(1));
      const joined = {
        to: POOL,
        data: poolData("join", { nullifiers: [one, two] }),
      };
      await expect(relayer.submit(joined)).rejects.toMatchObject({
        error: "note-on-its-way",
      });
      chain.mine();
      await relayer.tend();
      chain.poolError = "NullifierAlreadySpent";
      await expect(relayer.submit(joined)).rejects.toMatchObject({
        error: "NullifierAlreadySpent",
      });
      expect(chain.taken).toHaveLength(1);
    },
  );

  it("after a restart: the same hash, signed once", async () => {
    const { chain, relayer, restart } = setUp();
    const first = await relayer.submit(withdraw(1));
    const again = restart().relayer;
    expect(await again.submit(withdraw(1))).toBe(first);
    expect(await again.submit(withdraw(1, { proof: "0x5678" }))).toBe(first);
    expect(chain.taken).toHaveLength(1);
  });

  it("lands again after the first one reverted in its block", async () => {
    const { chain, relayer } = setUp();
    const first = await relayer.submit(withdraw(1));
    chain.mine("0x0");
    expect(await relayer.status(first)).toMatchObject({ state: "reverted" });
    const second = await relayer.submit(withdraw(1));
    expect(second).not.toBe(first);
    expect(chain.taken).toHaveLength(2);
  });

  it("while the first is on its way out and then refused: no caller gets a dead hash", async () => {
    const { chain, relayer } = setUp();
    chain.refuses = new RpcError(-32000, "txpool is full");
    let second: Promise<unknown> | undefined;
    chain.onBroadcast = () => {
      second ??= relayer.submit(withdraw(1)).catch((cause) => cause.error);
    };
    await expect(relayer.submit(withdraw(1))).rejects.toEqual(
      refused("trouble"),
    );
    expect(await second).toBe("trouble");
  });
});

describe("status", () => {
  it("answers by transaction hash and by call hash, until and after it lands", async () => {
    const { chain, relayer } = setUp();
    const call = withdraw(1);
    const txHash = await relayer.submit(call);
    const callHash = keccak256(call.data);
    const upper = `0x${txHash.slice(2).toUpperCase()}`;
    for (const hash of [txHash, callHash, upper])
      expect(await relayer.status(hash)).toEqual({ state: "pending", txHash });
    chain.mine();
    for (const hash of [txHash, callHash, upper])
      expect(await relayer.status(hash)).toEqual({
        state: "included",
        txHash,
        blockNumber: 101,
      });
  });

  it("says pending with no hash while the call is in hand", async () => {
    const { chain, relayer } = setUp();
    let open = () => {};
    chain.gate = new Promise((done) => (open = done));
    const call = withdraw(1);
    const landing = relayer.submit(call);
    expect(await relayer.status(keccak256(call.data))).toEqual({
      state: "pending",
      txHash: null,
    });
    open();
    await landing;
  });

  it("keeps a refusal for a caller whose answer was lost, until the call lands", async () => {
    const { chain, relayer } = setUp();
    const call = withdraw(1);
    chain.poolError = "InvalidRoot";
    await relayer.submit(call).catch(() => undefined);
    const hash = keccak256(call.data);
    expect(await relayer.status(hash)).toMatchObject({
      state: "refused",
      error: "InvalidRoot",
    });
    chain.poolError = null;
    const txHash = await relayer.submit(call);
    expect(await relayer.status(hash)).toEqual({ state: "pending", txHash });
  });

  it("says unknown for a hash it never saw", async () => {
    const { relayer } = setUp();
    expect(await relayer.status(word(5))).toEqual({ state: "unknown" });
  });
});

describe("nonces", () => {
  it.each([false, true])(
    "are never shared by calls at the same time (a node that counts late: %s)",
    async (lags: boolean) => {
      const { chain, relayer } = setUp();
      chain.lags = lags;
      chain.leaves = 5n;
      await Promise.all([
        ...[1, 2, 3, 4, 5, 6].map((n) => relayer.submit(withdraw(n))),
        relayer.drip({ address: ALICE }),
        relayer.tend(),
      ]);
      const nonces = chain.taken.map((tx) => tx.nonce).sort((a, b) => a - b);
      expect(nonces).toEqual([0, 1, 2, 3, 4, 5, 6, 7, 8]);
    },
  );

  it("are not reused after a refused broadcast when the node counts late", async () => {
    const { chain, relayer } = setUp();
    chain.lags = true;
    await relayer.submit(withdraw(1));
    chain.refuses = new RpcError(-32000, "txpool is full");
    await relayer.submit(withdraw(2)).catch(() => undefined);
    chain.refuses = null;
    await relayer.submit(withdraw(3));
    expect(chain.taken.map((tx) => tx.nonce)).toEqual([0, 1]);
  });

  it("are not reused after a restart when the node counts late", async () => {
    const { chain, relayer, restart } = setUp();
    chain.lags = true;
    await relayer.submit(withdraw(1));
    await restart().relayer.submit(withdraw(2));
    expect(chain.taken.map((tx) => tx.nonce)).toEqual([0, 1]);
  });
});

describe("a broadcast that fails", () => {
  it("frees the note when every server refuses", async () => {
    const { chain, relayer, store } = setUp();
    chain.refuses = new RpcError(-32000, "txpool is full");
    const call = withdraw(1);
    await expect(relayer.submit(call)).rejects.toMatchObject({
      error: "trouble",
      httpStatus: 503,
    });
    expect(await relayer.status(keccak256(call.data))).toMatchObject({
      state: "refused",
    });
    expect(store.weiSince(0)).toBe(0n);
    chain.refuses = null;
    const txHash = await relayer.submit(call);
    expect(chain.taken.map((tx) => tx.hash)).toEqual([txHash]);
  });

  it("holds the note when one server refuses and another gives no answer", async () => {
    const inTime = AbortSignal.timeout.bind(AbortSignal);
    vi.spyOn(AbortSignal, "timeout").mockImplementation(() => inTime(100));
    const full = await rpcServer(() => ({
      error: { code: -32000, message: "txpool is full" },
    }));
    const silent = await rpcServer(() => "hang");
    const { relayer, store } = setUp(
      {},
      { broadcast: (raw) => broadcast([full.url, silent.url], raw) },
    );
    const txHash = await relayer.submit(withdraw(1));
    expect(await relayer.submit(withdraw(1))).toBe(txHash);
    expect(store.pending().map((s) => s.txHash)).toEqual([txHash]);
    expect(silent.asked).toHaveLength(1);
  });
});

describe("the record", () => {
  it("forgets landed transactions after a week and keeps the ones on their way", async () => {
    const { chain, relayer, store } = setUp();
    const landed = await relayer.submit(withdraw(1));
    chain.mine();
    await relayer.status(landed);
    const waits = await relayer.submit(withdraw(2));
    chain.time += 7 * DAY + 1;
    await relayer.submit(withdraw(3));
    expect(store.find(landed)).toBeUndefined();
    expect(store.find(word(1))).toBeUndefined();
    expect(store.find(word(2))?.txHash).toBe(waits);
  });

  it("logs counts and error names, never an address, a hash or call data", async () => {
    const { chain, logs, relayer } = setUp();
    chain.leaves = 5n;
    await relayer.submit(withdraw(1));
    await relayer.submit(withdraw(1));
    await relayer.drip({ address: ALICE });
    await relayer.drip({ address: ALICE }).catch(() => undefined);
    await relayer.drip({ address: "0xnot-one" }).catch(() => undefined);
    await relayer.tend();
    chain.mine();
    await relayer.tend();
    await relayer.submit(CHECKPOINT);
    chain.poolError = "InvalidProof";
    await relayer.submit(withdraw(2)).catch(() => undefined);
    chain.poolError = null;
    chain.refuses = new RpcError(-32000, `${ALICE} lacks funds`);
    await relayer.submit(withdraw(2)).catch(() => undefined);
    expect(logs.map((l) => l.result)).toEqual(
      expect.arrayContaining([
        "sent",
        "repeat",
        "given",
        "already-given",
        "bad-address",
        "included",
        "InvalidProof",
        "trouble",
      ]),
    );
    expect(JSON.stringify(logs)).not.toMatch(/0x|[0-9a-f]{16}/i);
  });
});
