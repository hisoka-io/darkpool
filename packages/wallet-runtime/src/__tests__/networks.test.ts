import { getAddress, toBeHex } from "ethers";
import { describe, expect, it } from "vitest";
import { ClientError, localNetwork } from "../client/index.js";

const at = (n: number): string => getAddress(toBeHex(n, 20));
const TOKENS = [{ symbol: "hUSD", address: at(0xc0), decimals: 6 }];
const RPC = "http://127.0.0.1:8545";

const record = (changes: Record<string, unknown> = {}): string =>
  JSON.stringify({
    meta: { network: "localhost", chainId: 31_337, startBlock: 12 },
    contracts: {
      darkPool: at(0xb1).toLowerCase(),
      keystore: at(0xa5),
      exitQueue: at(0xa8).toLowerCase(),
    },
    compliance: { source: "test", publicKeyX: "7", publicKeyY: "11" },
    ...changes,
  });

const refusal = (make: () => unknown): ClientError => {
  try {
    make();
  } catch (err) {
    if (err instanceof ClientError) return err;
    throw err;
  }
  throw new Error("the record was not refused");
};

describe("a network from a local deployment record", () => {
  it("takes the pool, its keystore, start block, compliance key and payout queue from the record", () => {
    expect(localNetwork(record(), { rpcUrl: RPC, tokens: TOKENS })).toEqual({
      name: "Local development chain",
      config: {
        chainId: 31_337n,
        pool: at(0xb1),
        keystore: at(0xa5),
        startBlock: 12,
        complianceKey: { x: 7n, y: 11n },
        exitQueue: at(0xa8),
      },
      tokens: TOKENS,
      rpcUrls: [RPC, RPC],
      explorer: "",
    });
  });

  it("is refused for a record of another chain", () => {
    const sepolia = record({
      meta: { chainId: 11_155_111, startBlock: 12 },
    });
    const err = refusal(() =>
      localNetwork(sepolia, { rpcUrl: RPC, tokens: TOKENS }),
    );
    expect(err.code).toBe("CONFIG");
    expect(err.message).toMatch(
      /chain 11155111; a local network is chain 31337/,
    );
  });

  it.each([
    "https://ethereum-sepolia-rpc.publicnode.com",
    "http://127.0.0.1.example:8545",
    "http://10.0.0.7:8545",
    "not a url",
  ])("is refused for a node elsewhere: %s", (rpcUrl: string) => {
    const err = refusal(() =>
      localNetwork(record(), { rpcUrl, tokens: TOKENS }),
    );
    expect(err.code).toBe("CONFIG");
    expect(err.message).toMatch(/is not on it/);
  });

  it.each(["http://localhost:8545", "http://[::1]:8545", "http://127.9.9.9:1"])(
    "reads from this machine: %s",
    (rpcUrl: string) => {
      expect(
        localNetwork(record(), { rpcUrl, tokens: TOKENS }).rpcUrls,
      ).toEqual([rpcUrl, rpcUrl]);
    },
  );

  it.each([
    [{ compliance: { publicKeyX: "7" } }, /names no compliance key/],
    [{ compliance: { publicKeyX: "0x7", publicKeyY: "11" } }, /compliance key/],
    [{ compliance: undefined }, /names no compliance key/],
    [
      { contracts: { darkPool: at(0xb1), keystore: at(0xa5) } },
      /names no payout queue/,
    ],
  ])(
    "is refused for a record that lacks a part: %j",
    (changes: Record<string, unknown>, reason: RegExp) => {
      const err = refusal(() =>
        localNetwork(record(changes), { rpcUrl: RPC, tokens: TOKENS }),
      );
      expect(err.code).toBe("CONFIG");
      expect(err.message).toMatch(reason);
    },
  );
});
