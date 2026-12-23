import { chmodSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { getAddress, parseEther, Wallet } from "ethers";
import { afterEach, describe, expect, it } from "vitest";
import { configFromEnv } from "../config.js";
import { openKey, retireKey } from "../key.js";
import {
  GWEI,
  POOL,
  removeTempDirs,
  setUp,
  tempDir,
  TOKEN,
  withdraw,
} from "./fakeChain.js";

afterEach(removeTempDirs);

const ENV = {
  RELAYER_RPC_URLS: "https://a.example, https://b.example/rpc",
  RELAYER_POOL: POOL.toLowerCase(),
  RELAYER_STATE_DIR: "/state",
};

describe("settings", () => {
  it("fills in the ceilings and gives no test money unless a token is named", () => {
    expect(configFromEnv(ENV)).toEqual({
      chainId: 11_155_111n,
      rpcUrls: ["https://a.example/", "https://b.example/rpc"],
      pool: POOL,
      host: "127.0.0.1",
      port: 18_950,
      stateDir: "/state",
      maxGasPriceWei: GWEI,
      maxWeiPerDay: parseEther("0.01"),
      maxSpendsPerHour: 60,
      drip: null,
    });
  });

  it("reads every ceiling and the test money", () => {
    const config = configFromEnv({
      ...ENV,
      RELAYER_HOST: "0.0.0.0",
      RELAYER_PORT: "18951",
      RELAYER_MAX_GAS_PRICE_GWEI: "2.5",
      RELAYER_MAX_ETH_PER_DAY: "0.02",
      RELAYER_MAX_SPENDS_PER_HOUR: "7",
      RELAYER_DRIP_TOKEN: TOKEN.toLowerCase(),
      RELAYER_DRIPS_PER_DAY: "3",
    });
    expect(config).toMatchObject({
      host: "0.0.0.0",
      port: 18_951,
      maxGasPriceWei: (GWEI * 5n) / 2n,
      maxWeiPerDay: parseEther("0.02"),
      maxSpendsPerHour: 7,
      drip: {
        token: getAddress(TOKEN),
        tokenAmount: 100_000_000n,
        wei: parseEther("0.0002"),
        maxWei: parseEther("0.001"),
        perDay: 3,
        keepWei: parseEther("0.005"),
      },
    });
  });

  it.each([
    ["RELAYER_RPC_URLS", undefined],
    ["RELAYER_POOL", ""],
    ["RELAYER_STATE_DIR", undefined],
    ["RELAYER_MAX_SPENDS_PER_HOUR", "-1"],
    ["RELAYER_PORT", "1.5"],
  ])("names %s when it is %j", (name: string, value: string | undefined) => {
    expect(() => configFromEnv({ ...ENV, [name]: value })).toThrow(name);
  });
});

describe("the chain", () => {
  const LOCAL = {
    ...ENV,
    RELAYER_RPC_URLS:
      "http://127.0.0.1:8545, http://localhost:8546/, http://[::1]:8547, http://127.4.5.6:1",
  };

  it("is Sepolia unless told otherwise, also for servers on this machine", () => {
    expect(configFromEnv(ENV).chainId).toBe(11_155_111n);
    expect(configFromEnv(LOCAL).chainId).toBe(11_155_111n);
    expect(
      configFromEnv({ ...ENV, RELAYER_CHAIN_ID: "11155111" }).chainId,
    ).toBe(11_155_111n);
  });

  it("is the local development chain when every server is this machine", () => {
    expect(configFromEnv({ ...LOCAL, RELAYER_CHAIN_ID: "31337" }).chainId).toBe(
      31_337n,
    );
  });

  it.each([
    ["https://a.example", /a\.example is not/],
    ["http://127.0.0.1:8545, https://b.example/rpc", /b\.example is not/],
    ["http://127.0.0.1.example:8545", /127\.0\.0\.1\.example:8545 is not/],
    ["http://localhost.example", /localhost\.example is not/],
    ["http://10.0.0.7:8545, http://192.168.1.2:8545", /are not/],
  ])(
    "is not the local development chain with a server elsewhere: %s",
    (urls: string, reason: RegExp) => {
      expect(() =>
        configFromEnv({
          ...ENV,
          RELAYER_RPC_URLS: urls,
          RELAYER_CHAIN_ID: "31337",
        }),
      ).toThrow(reason);
    },
  );

  it.each(["1", "0x7a69", "31337 ", "-31337", "sepolia"])(
    "is never chain %j",
    (id: string) => {
      expect(() => configFromEnv({ ...LOCAL, RELAYER_CHAIN_ID: id })).toThrow(
        /RELAYER_CHAIN_ID is .*; this relayer runs on 11155111, or on 31337 of this machine/,
      );
    },
  );
});

describe("the key", () => {
  it("is made once, for its owner's eyes alone", () => {
    const dir = join(tempDir(), "state");
    const { address } = openKey(dir);
    expect(statSync(join(dir, "key")).mode & 0o777).toBe(0o600);
    expect(statSync(dir).mode & 0o777).toBe(0o700);
    expect(openKey(dir).address).toBe(address);
  });

  it("is turned down when others may read it, with no word of it in the error", () => {
    const dir = tempDir();
    openKey(dir);
    const secret = readFileSync(join(dir, "key"), "utf8");
    chmodSync(join(dir, "key"), 0o640);
    let said = "";
    try {
      openKey(dir);
    } catch (cause) {
      said = String((cause as Error).stack);
    }
    expect(said).toMatch(/chmod 600/);
    expect(said).not.toContain(secret.slice(2));
  });

  it("is set aside whole, and the next start makes another", () => {
    const dir = tempDir();
    const { address } = openKey(dir);
    const aside = retireKey(dir, 1_234);
    expect(new Wallet(readFileSync(aside, "utf8")).address).toBe(address);
    expect(statSync(aside).mode & 0o777).toBe(0o600);
    expect(openKey(dir).address).not.toBe(address);
  });

  it("never enters the record, which its owner alone may read", async () => {
    const { config, relayer, stateFile, wallet } = setUp();
    await relayer.submit(withdraw(1));
    const mode = statSync(join(config.stateDir, "state.json")).mode;
    expect(mode & 0o777).toBe(0o600);
    expect(stateFile()).not.toContain(wallet.privateKey.slice(2));
  });
});
