import { afterEach, describe, expect, it, vi } from "vitest";
import { assertChain, broadcast, rpcOver } from "../rpc.js";
import { POOL } from "./fakeChain.js";
import { closeServers, type Reply, rpcServer } from "./servers.js";

afterEach(async () => {
  vi.restoreAllMocks();
  await closeServers();
});

const says = (message: string, code = -32000, data?: unknown) => ({
  error: { code, message, data },
});
const node = (chainId: string, code: string) =>
  rpcServer((method) => ({
    result: method === "eth_chainId" ? chainId : code,
  }));

describe("asking the servers", () => {
  it.each(["cut", "busy", says("limit exceeded", -32005)] as const)(
    "goes on to the next server after %j",
    async (trouble: Reply) => {
      const first = await rpcServer(() => trouble);
      const spare = await rpcServer(() => ({ result: "0x7" }));
      const rpc = rpcOver([first.url, spare.url]);
      expect(await rpc("eth_blockNumber", [])).toBe("0x7");
      expect(first.asked).toHaveLength(1);
    },
  );

  it("goes on with the server that answered last", async () => {
    let up = false;
    const first = await rpcServer(() => (up ? { result: "0x1" } : "cut"));
    const spare = await rpcServer(() => ({ result: "0x2" }));
    const rpc = rpcOver([first.url, spare.url]);
    expect(await rpc("eth_gasPrice", [])).toBe("0x2");
    up = true;
    expect(await rpc("eth_gasPrice", [])).toBe("0x2");
    expect(first.asked).toHaveLength(1);
  });

  it("leaves a server that fell behind for the spare", async () => {
    const block = (age: number) => ({
      result: {
        timestamp: `0x${Math.floor(Date.now() / 1000 - age).toString(16)}`,
      },
    });
    const stuck = await rpcServer(() => block(200));
    const spare = await rpcServer(() => block(12));
    const rpc = rpcOver([stuck.url, spare.url]);
    expect(await rpc("eth_getBlockByNumber", ["latest", false])).toMatchObject(
      block(12).result,
    );
    await rpc("eth_getBlockByNumber", ["0x1", false]);
    expect(stuck.asked).toHaveLength(1);
    await expect(
      rpcOver([stuck.url])("eth_getBlockByNumber", ["latest", false]),
    ).rejects.toThrow(/behind/);
    await expect(
      rpcOver([stuck.url])("eth_getBlockByNumber", ["0x1", false]),
    ).resolves.toBeDefined();
  });

  it("leaves a silent server for the spare after 4 s", async () => {
    const silent = await rpcServer(() => "hang");
    const spare = await rpcServer(() => ({ result: "0x2" }));
    const start = performance.now();
    expect(await rpcOver([silent.url, spare.url])("eth_gasPrice", [])).toBe(
      "0x2",
    );
    expect(performance.now() - start).toBeLessThan(8_000);
  });

  it("stops at a revert and keeps the node's code and data", async () => {
    const first = await rpcServer(() => says("execution reverted", 3, "0xab"));
    const spare = await rpcServer(() => ({ result: "0x" }));
    await expect(
      rpcOver([first.url, spare.url])("eth_call", []),
    ).rejects.toMatchObject({ code: 3, data: "0xab" });
    expect(spare.asked).toEqual([]);
  });

  it("passes on an answer of null", async () => {
    const { url } = await rpcServer(() => ({ result: null }));
    expect(await rpcOver([url])("eth_getTransactionReceipt", [])).toBeNull();
  });
});

describe("sending a transaction out", () => {
  it("hands it to every server", async () => {
    const seen: unknown[] = [];
    const servers = await Promise.all(
      [1, 2].map(() =>
        rpcServer((method, params) => {
          seen.push([method, params]);
          return { result: "0x1" };
        }),
      ),
    );
    await broadcast(
      servers.map((s) => s.url),
      "0xabcd",
    );
    await vi.waitFor(() =>
      expect(seen).toEqual(
        [1, 2].map(() => ["eth_sendRawTransaction", ["0xabcd"]]),
      ),
    );
  });

  it("goes on once one server took it, without waiting for a silent one", async () => {
    const silent = await rpcServer(() => "hang");
    const good = await rpcServer(() => ({ result: "0x1" }));
    const late = new Promise((_, fail) =>
      setTimeout(() => fail(new Error("still waiting")), 2_000),
    );
    await Promise.race([broadcast([silent.url, good.url], "0x"), late]);
  });

  it("fails when each server refuses it", async () => {
    const servers = await Promise.all([
      rpcServer(() => says("insufficient funds for gas")),
      rpcServer(() => says("nonce too low")),
    ]);
    await expect(
      broadcast(
        servers.map((s) => s.url),
        "0x",
      ),
    ).rejects.toThrow("insufficient funds for gas");
  });

  it("counts as sent when the only error leaves the matter open", async () => {
    const slow = await rpcServer(() => says("request timed out", -32002));
    await expect(broadcast([slow.url], "0x")).resolves.toBeUndefined();
  });

  it.each(["cut", "busy", says("already known"), { result: "0x1" }] as const)(
    "counts as sent when one refuses and the other answers %j",
    async (other: Reply) => {
      const full = await rpcServer(() => says("nonce too low"));
      const two = await rpcServer(() => other);
      await expect(
        broadcast([full.url, two.url], "0x"),
      ).resolves.toBeUndefined();
    },
  );
});

const SEPOLIA = 11_155_111n;
const LOCAL = 31_337n;

describe("before the start", () => {
  it("holds every server to the chain it was set to", async () => {
    const local = await node("0x7a69", "0x6080");
    const sepolia = await node("0xaa36a7", "0x6080");
    await assertChain([local.url], POOL, LOCAL);
    await expect(assertChain([local.url], POOL, SEPOLIA)).rejects.toThrow(
      /serves chain 31337; this relayer runs on 11155111 only/,
    );
    await expect(
      assertChain([local.url, sepolia.url], POOL, LOCAL),
    ).rejects.toThrow(/serves chain 11155111; this relayer runs on 31337 only/);
  });

  it("goes on when every server serves Sepolia and has the pool", async () => {
    const [a, b] = await Promise.all([
      node("0xaa36a7", "0x6080"),
      node("0xaa36a7", "0x6080"),
    ]);
    await assertChain([a.url, b.url], POOL, SEPOLIA);
    for (const { asked } of [a, b])
      expect(asked).toEqual(["eth_chainId", "eth_getCode"]);
  });

  it("refuses another chain, on the spare server too", async () => {
    const good = await node("0xaa36a7", "0x6080");
    const mainnet = await node("0x1", "0x6080");
    for (const urls of [[mainnet.url], [good.url, mainnet.url]])
      await expect(assertChain(urls, POOL, SEPOLIA)).rejects.toThrow(
        /serves chain 1; this relayer runs on 11155111 only/,
      );
  });

  it("refuses when no contract is at the pool address", async () => {
    const empty = await node("0xaa36a7", "0x");
    await expect(assertChain([empty.url], POOL, SEPOLIA)).rejects.toThrow(
      /no contract at the pool address/,
    );
  });

  it("starts while one server is silent, and not while all are", async () => {
    const good = await node("0xaa36a7", "0x6080");
    const silent = await rpcServer(() => "cut");
    await assertChain([silent.url, good.url], POOL, SEPOLIA);
    await expect(assertChain([silent.url], POOL, SEPOLIA)).rejects.toThrow(
      /no RPC server answers: 127\.0\.0\.1/,
    );
  });
});
