import { afterEach, describe, expect, it } from "vitest";
import { parseEther } from "ethers";
import { configFromEnv } from "../config.js";
import { isRevert, RpcError } from "../rpc.js";
import { removeTempDirs, setUp, withdraw } from "./fakeChain.js";

afterEach(removeTempDirs);

const VISITOR = `0x${"ab".repeat(20)}`;

describe("limits that hold whatever the chain does", () => {
  it("no transaction can cost more than the day's books count for it", async () => {
    const { chain, relayer, store } = setUp();
    await relayer.submit(withdraw(1));
    const [tx] = chain.taken;
    expect(store.weiSince(0)).toBe(tx!.gasLimit * tx!.maxFeePerGas!);
  });

  it("a call that needs more gas than an honest one is turned down unsent", async () => {
    const { chain, relayer } = setUp();
    chain.gas = 3_000_001;
    await expect(relayer.submit(withdraw(1))).rejects.toMatchObject({
      error: "too-much-gas",
    });
    expect(chain.taken).toHaveLength(0);
  });

  it("it pauses before a spend could fail for want of gas money", async () => {
    const { chain, relayer } = setUp();
    chain.wei.set(relayer.address, parseEther("0.0029"));
    await expect(relayer.info()).resolves.toMatchObject({
      paused: "the relayer is out of gas money",
    });
  });

  it("a checkpoint that reverts is not tried again every round", async () => {
    const { chain, relayer } = setUp();
    chain.leaves = 5n;
    await relayer.tend();
    chain.mine("0x0");
    await relayer.tend();
    await relayer.tend();
    expect(chain.taken).toHaveLength(1);
    chain.time += 11 * 60_000;
    await relayer.tend();
    expect(chain.taken).toHaveLength(2);
  });
});

describe("answers", () => {
  it("another proof for a landed note is found by its own hash too", async () => {
    const { relayer } = setUp();
    const { keccak256 } = await import("ethers");
    const txHash = await relayer.submit(withdraw(1));
    const other = withdraw(1, { proof: "0x5678" });
    await expect(relayer.submit(other)).resolves.toBe(txHash);
    await expect(relayer.status(keccak256(other.data))).resolves.toMatchObject({
      txHash,
    });
  });

  it("a rate limit that carries text in its data is not a revert", () => {
    expect(isRevert(new RpcError(-32005, "limit", "slow down"))).toBe(false);
    expect(isRevert(new RpcError(-32000, "x", "0x1234"))).toBe(true);
  });
});

describe("test money", () => {
  it("its ETH half goes out later when a server turned only that away", async () => {
    const { chain, relayer } = setUp();
    let sent = 0;
    chain.onBroadcast = () => {
      sent += 1;
      chain.refuses = sent === 2 ? new RpcError(-32000, "pool is full") : null;
    };
    await expect(relayer.drip({ address: VISITOR })).resolves.toHaveLength(2);
    expect(chain.taken).toHaveLength(1);
    chain.time += 31_000;
    await relayer.tend();
    expect(new Set(chain.taken.map((tx) => tx.nonce))).toEqual(new Set([0, 1]));
  });
});

describe("settings", () => {
  const env = {
    RELAYER_RPC_URLS: "https://a.example",
    RELAYER_POOL: `0x${"12".repeat(20)}`,
    RELAYER_STATE_DIR: "/tmp/x",
    RELAYER_DRIP_TOKEN: `0x${"34".repeat(20)}`,
  };
  it("refuses amounts that would stall it", () => {
    expect(configFromEnv(env).drip).not.toBeNull();
    for (const [name, value] of [
      ["RELAYER_DRIP_ETH", "0"],
      ["RELAYER_MAX_ETH_PER_DAY", "0"],
      ["RELAYER_MAX_GAS_PRICE_GWEI", "0.05"],
    ])
      expect(() => configFromEnv({ ...env, [name!]: value })).toThrow(name);
  });
});
