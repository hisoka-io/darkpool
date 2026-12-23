import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { RpcError } from "../rpc.js";
import { CHECKPOINT, removeTempDirs, setUp, withdraw } from "./fakeChain.js";

afterEach(removeTempDirs);

describe("checkpoints", () => {
  it("sends one when a leaf waits, and no second before or after it lands", async () => {
    const { chain, relayer } = setUp();
    chain.leaves = 5n;
    await relayer.tend();
    expect(chain.taken).toHaveLength(1);
    expect(chain.taken[0]).toMatchObject(CHECKPOINT);
    await relayer.tend();
    chain.mine();
    await relayer.tend();
    await relayer.tend();
    expect(chain.taken).toHaveLength(1);
    chain.leaves = 6n;
    await relayer.tend();
    expect(chain.taken).toHaveLength(2);
  });

  it("sends none when every leaf is under a saved root", async () => {
    const { chain, relayer } = setUp();
    await relayer.tend();
    expect(chain.taken).toEqual([]);
  });

  it("sends none while paused", async () => {
    const { chain, config, relayer } = setUp();
    chain.leaves = 5n;
    writeFileSync(join(config.stateDir, "pause"), "");
    await relayer.tend();
    expect(chain.taken).toEqual([]);
  });

  it("sends one for two rounds of upkeep at the same time", async () => {
    const { chain, relayer } = setUp();
    chain.leaves = 5n;
    await Promise.all([relayer.tend(), relayer.tend()]);
    expect(chain.taken).toHaveLength(1);
  });

  it("sends one when a caller asks during upkeep", async () => {
    const { chain, relayer } = setUp();
    chain.leaves = 5n;
    await Promise.all([relayer.tend(), relayer.submit(CHECKPOINT)]);
    expect(chain.taken).toHaveLength(1);
  });

  it("gives a caller the one on its way, then the one that landed", async () => {
    const { chain, relayer } = setUp();
    chain.leaves = 5n;
    const txHash = await relayer.submit(CHECKPOINT);
    expect(await relayer.submit(CHECKPOINT)).toBe(txHash);
    chain.mine();
    await relayer.tend();
    expect(await relayer.submit(CHECKPOINT)).toBe(txHash);
    expect(chain.taken).toHaveLength(1);
  });

  it("tells a caller when nothing waits", async () => {
    const { chain, relayer } = setUp();
    await expect(relayer.submit(CHECKPOINT)).rejects.toMatchObject({
      error: "nothing-waits",
    });
    expect(chain.taken).toEqual([]);
  });
});

describe("a transaction that has not landed", () => {
  it("goes out again after half a minute, the same one, until it lands", async () => {
    const { chain, relayer } = setUp();
    const txHash = await relayer.submit(withdraw(1));
    chain.time += 30_000;
    await relayer.tend();
    expect(chain.taken).toHaveLength(1);
    chain.time += 1;
    await relayer.tend();
    expect(chain.taken.map((tx) => tx.hash)).toEqual([txHash, txHash]);
    chain.mine();
    await relayer.tend();
    await relayer.tend();
    expect(chain.taken).toHaveLength(2);
  });

  it("goes out again after a restart", async () => {
    const { chain, relayer, restart } = setUp();
    const txHash = await relayer.submit(withdraw(1));
    chain.time += 30_001;
    await restart().relayer.tend();
    expect(chain.taken.map((tx) => tx.hash)).toEqual([txHash, txHash]);
  });

  it("stays on the books when a server refuses the second copy", async () => {
    const { chain, relayer } = setUp();
    const txHash = await relayer.submit(withdraw(1));
    chain.time += 30_001;
    chain.refuses = new RpcError(-32000, "nonce too low");
    await relayer.tend();
    expect(await relayer.submit(withdraw(1))).toBe(txHash);
  });
});
