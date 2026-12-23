import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { Wallet } from "ethers";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { POOL, removeTempDirs, tempDir } from "./fakeChain.js";
import { closeServers, rpcServer } from "./servers.js";

const argv = process.argv;
let said = "";
let exits: unknown[] = [];

beforeEach(() => {
  said = "";
  exits = [];
  const hear = (text: unknown) => {
    said += String(text);
    return true;
  };
  vi.spyOn(process.stdout, "write").mockImplementation(hear);
  vi.spyOn(process.stderr, "write").mockImplementation(hear);
  vi.spyOn(process, "exit").mockImplementation(((code: unknown) => {
    exits.push(code);
  }) as never);
});

afterEach(async () => {
  process.argv = argv;
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
  await closeServers();
  removeTempDirs();
});

async function run(
  settings: Record<string, string>,
  ...command: string[]
): Promise<void> {
  process.argv = [argv[0]!, "howl-relayer", ...command];
  for (const [name, value] of Object.entries(settings)) vi.stubEnv(name, value);
  vi.resetModules();
  await import("../main.js");
}

const sepolia = (chainId: string, code: string) =>
  rpcServer((method) => ({
    result: method === "eth_chainId" ? chainId : code,
  }));

describe("howl-relayer", () => {
  it.each([
    ["on another chain", "0x1", "0x6080", /serves chain 1/],
    ["with no pool code", "0xaa36a7", "0x", /no contract at the pool/],
  ])(
    "does not start %s, and makes no key",
    async (_: string, id: string, code: string, reason: RegExp) => {
      const { url } = await sepolia(id, code);
      const dir = join(tempDir(), "state");
      await run({
        RELAYER_RPC_URLS: url,
        RELAYER_POOL: POOL,
        RELAYER_STATE_DIR: dir,
        RELAYER_PORT: "0",
      });
      await vi.waitFor(() => expect(exits).toEqual([1]));
      expect(said).toMatch(reason);
      expect(said).not.toContain("listens");
      expect(existsSync(dir)).toBe(false);
    },
  );

  it("starts on the local development chain of this machine when set to it", async () => {
    const local = await sepolia("0x7a69", "0x6080");
    await run({
      RELAYER_RPC_URLS: local.url,
      RELAYER_POOL: POOL,
      RELAYER_STATE_DIR: tempDir(),
      RELAYER_PORT: "0",
      RELAYER_CHAIN_ID: "31337",
    });
    await vi.waitFor(() => expect(said).toContain("listens"));
    process.emit("SIGTERM");
    await vi.waitFor(() => expect(exits).toEqual([0]));
    process.removeAllListeners("SIGINT");
  });

  it("starts on Sepolia, prints its address and never its key, and stops on SIGTERM", async () => {
    const { url } = await sepolia("0xaa36a7", "0x6080");
    const dir = tempDir();
    await run({
      RELAYER_RPC_URLS: url,
      RELAYER_POOL: POOL,
      RELAYER_STATE_DIR: dir,
      RELAYER_PORT: "0",
    });
    await vi.waitFor(() => expect(said).toContain("listens"));
    const key = readFileSync(join(dir, "key"), "utf8");
    expect(said).toContain(new Wallet(key).address);
    expect(said).not.toContain(key.slice(2));
    process.emit("SIGTERM");
    await vi.waitFor(() => expect(exits).toEqual([0]));
    process.removeAllListeners("SIGINT");
  });

  it("prints the address to fund, and sets a key aside", async () => {
    const dir = tempDir();
    await run({ RELAYER_STATE_DIR: dir }, "address");
    const key = readFileSync(join(dir, "key"), "utf8");
    expect(said).toBe(`${new Wallet(key).address}\n`);
    await run({ RELAYER_STATE_DIR: dir }, "new-key");
    expect(existsSync(join(dir, "key"))).toBe(false);
    expect(said).not.toContain(key.slice(2));
  });

  it("names its commands when it gets another", async () => {
    await run({}, "print-key");
    await vi.waitFor(() => expect(exits).toEqual([1]));
    expect(said).toMatch(/the commands are: address, new-key/);
  });
});
