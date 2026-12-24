import { describe, expect, it, vi } from "vitest";
import { configFromEnv } from "../config.js";
import { POOL } from "./fakeChain.js";

vi.mock("@hisoka/wallet-runtime", async (original) => ({
  ...(await original<typeof import("@hisoka/wallet-runtime")>()),
  HARDHAT_CHAIN_ID: 31_338n,
  isThisMachine: (url: string) => new URL(url).hostname === "node.example",
}));

const env = (url: string, chainId: string) => ({
  RELAYER_RPC_URLS: url,
  RELAYER_POOL: POOL,
  RELAYER_STATE_DIR: "/state",
  RELAYER_CHAIN_ID: chainId,
});

describe("the local development chain of the relayer", () => {
  it("is the wallet runtime's chain id, for the hosts the wallet runtime calls this machine", () => {
    expect(configFromEnv(env("https://node.example", "31338")).chainId).toBe(
      31_338n,
    );
    expect(() => configFromEnv(env("http://127.0.0.1:8545", "31338"))).toThrow(
      /127\.0\.0\.1:8545 is not/,
    );
    expect(() => configFromEnv(env("https://node.example", "31337"))).toThrow(
      /RELAYER_CHAIN_ID is 31337/,
    );
  });
});
