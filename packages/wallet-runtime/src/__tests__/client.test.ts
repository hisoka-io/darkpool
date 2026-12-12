import { chmodSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { getAddress, JsonRpcProvider, Wallet } from "ethers";
import { describe, expect, it } from "vitest";
import {
  ClientError,
  parseArgs,
  poolConfigFromJson,
  signerFrom,
} from "../client/index.js";

const POOL = "0x00000000000000000000000000000000000000b1";
const KEYSTORE = "0x00000000000000000000000000000000000000a5";

describe("client pool config", () => {
  it("reads the deployment record deploy.ts writes and the plain shape alike", () => {
    const want = {
      chainId: 11155111n,
      pool: getAddress(POOL),
      keystore: getAddress(KEYSTORE),
      startBlock: 42,
    };
    expect(
      poolConfigFromJson(
        JSON.stringify({
          meta: { chainId: 11155111, startBlock: 42, network: "sepolia" },
          contracts: { darkPool: POOL, keystore: KEYSTORE, timelock: POOL },
        }),
      ),
    ).toEqual(want);
    expect(
      poolConfigFromJson(
        JSON.stringify({
          chainId: "11155111",
          pool: POOL,
          keystore: KEYSTORE,
          startBlock: 42,
        }),
      ),
    ).toEqual(want);
  });

  it("refuses a config that is not JSON, names no pool, or carries a bad chain id or block", () => {
    expect(() => poolConfigFromJson("{")).toThrow(/not JSON/);
    expect(() =>
      poolConfigFromJson(
        JSON.stringify({ chainId: 1, keystore: KEYSTORE, startBlock: 0 }),
      ),
    ).toThrow(/pool is not an address/);
    expect(() =>
      poolConfigFromJson(
        JSON.stringify({
          chainId: 0,
          pool: POOL,
          keystore: KEYSTORE,
          startBlock: 0,
        }),
      ),
    ).toThrow(/chainId must be positive/);
    expect(() =>
      poolConfigFromJson(
        JSON.stringify({
          meta: { chainId: 1, startBlock: -1 },
          contracts: { darkPool: POOL, keystore: KEYSTORE },
        }),
      ),
    ).toThrow(/meta.startBlock is not a block number/);
  });
});

describe("client command line", () => {
  it("parses a command and its flags", () => {
    const args = parseArgs([
      "path",
      "--rpc",
      "http://127.0.0.1:8545",
      "--amount",
      "100",
    ]);
    expect(args.command).toBe("path");
    expect(Object.fromEntries(args.flags)).toEqual({
      rpc: "http://127.0.0.1:8545",
      amount: "100",
    });
  });

  it("refuses an unknown command, an unknown or repeated flag, and a flag without its value", () => {
    expect(() => parseArgs(["send"])).toThrow(/first argument is the command/);
    expect(() => parseArgs(["status", "--key", "x"])).toThrow(
      /unknown flag --key/,
    );
    expect(() => parseArgs(["status", "--rpc", "a", "--rpc", "b"])).toThrow(
      /given twice/,
    );
    expect(() => parseArgs(["status", "--rpc", "--pool", "p"])).toThrow(
      /--rpc needs a value/,
    );
  });

  it("takes exactly one signer, and refuses a key file other users can read or one that holds no key", async () => {
    const provider = new JsonRpcProvider("http://127.0.0.1:1", 31337, {
      staticNetwork: true,
    });
    const dir = mkdtempSync(join(tmpdir(), "howl-client-"));
    const keyFile = join(dir, "key");
    const key = Wallet.createRandom().privateKey;
    writeFileSync(keyFile, `${key}\n`, { mode: 0o600 });
    const signer = await signerFrom(
      parseArgs(["status", "--signer-key-file", keyFile]),
      provider,
    );
    expect(await signer.getAddress()).toBe(new Wallet(key).address);

    await expect(signerFrom(parseArgs(["status"]), provider)).rejects.toThrow(
      /name exactly one signer/,
    );
    await expect(
      signerFrom(
        parseArgs(["status", "--signer-key-file", keyFile, "--unlocked", POOL]),
        provider,
      ),
    ).rejects.toThrow(/name exactly one signer/);
    chmodSync(keyFile, 0o644);
    await expect(
      signerFrom(parseArgs(["status", "--signer-key-file", keyFile]), provider),
    ).rejects.toThrow(/readable by other users/);
    const notKey = join(dir, "not-a-key");
    writeFileSync(notKey, "abandon abandon\n", { mode: 0o600 });
    await expect(
      signerFrom(parseArgs(["status", "--signer-key-file", notKey]), provider),
    ).rejects.toThrow(ClientError);
    provider.destroy();
  });
});
