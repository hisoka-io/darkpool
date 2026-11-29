import { expect } from "chai";
import { ethers, network } from "hardhat";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import { SAFE_V141, assertCanonicalSafeStack } from "../../scripts/gov/safe";
import {
  LOCAL_CHAIN_ID,
  SafeStackInstallError,
  assertLocalChain,
  canonicalRuntimeCode,
  installSafeStack,
} from "../../scripts/gov/install-safe-stack";
import {
  DEFAULT_LOCALHOST_RPC_URL,
  LocalNetworkEnvError,
  dotenvSkipped,
  localhostRpcUrl,
} from "../../scripts/local-network-env";

const RUNTIME_FILE = path.join(
  __dirname,
  "../../scripts/gov/safe-v141-runtime.json",
);
const SAFE_THRESHOLD_SLOT = 4n;

function withRuntime(edit: (runtime: Record<string, string>) => void): string {
  const doc = JSON.parse(fs.readFileSync(RUNTIME_FILE, "utf8")) as {
    runtimeCode: Record<string, string>;
  };
  edit(doc.runtimeCode);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "safe-runtime-"));
  const file = path.join(dir, "runtime.json");
  fs.writeFileSync(file, JSON.stringify(doc));
  return file;
}

describe("Local rehearsal tooling", function () {
  describe("localhost network URL", function () {
    it("defaults to 127.0.0.1:8545", function () {
      expect(localhostRpcUrl(undefined)).to.equal(DEFAULT_LOCALHOST_RPC_URL);
      expect(localhostRpcUrl("")).to.equal(DEFAULT_LOCALHOST_RPC_URL);
    });

    it("accepts every loopback host on any port", function () {
      for (const url of [
        "http://127.0.0.1:18611",
        "http://localhost:9545",
        "http://[::1]:8545",
      ]) {
        expect(localhostRpcUrl(url)).to.equal(url);
      }
    });

    it("refuses a host that is not loopback", function () {
      for (const url of [
        "http://10.0.0.5:8545",
        "http://127.0.0.1.example.com:8545",
        "http://rpc.example.org",
      ]) {
        expect(() => localhostRpcUrl(url)).to.throw(
          LocalNetworkEnvError,
          "must name a loopback host",
        );
      }
    });

    it("refuses every scheme but http, and text that is not a URL", function () {
      for (const url of ["https://127.0.0.1:8545", "ws://127.0.0.1:8546"]) {
        expect(() => localhostRpcUrl(url)).to.throw(
          LocalNetworkEnvError,
          "must use http",
        );
      }
      expect(() => localhostRpcUrl("127.0.0.1:8545")).to.throw(
        LocalNetworkEnvError,
      );
      expect(() => localhostRpcUrl("not a url")).to.throw(
        LocalNetworkEnvError,
        "is not a URL",
      );
    });
  });

  describe("SKIP_DOTENV", function () {
    it("loads .env unless the value is 1", function () {
      expect(dotenvSkipped(undefined)).to.equal(false);
      expect(dotenvSkipped("")).to.equal(false);
      expect(dotenvSkipped("1")).to.equal(true);
      expect(dotenvSkipped(" 1 ")).to.equal(true);
    });

    it("refuses any other value", function () {
      for (const raw of ["0", "true", "yes"]) {
        expect(() => dotenvSkipped(raw)).to.throw(
          LocalNetworkEnvError,
          `SKIP_DOTENV=${raw} must be "1" or unset.`,
        );
      }
    });
  });

  describe("install-safe-stack", function () {
    it("runs only on the local development chain", function () {
      expect(() => assertLocalChain("hardhat", LOCAL_CHAIN_ID)).not.to.throw();
      expect(() =>
        assertLocalChain("localhost", LOCAL_CHAIN_ID),
      ).not.to.throw();
      expect(() => assertLocalChain("fuji", LOCAL_CHAIN_ID)).to.throw(
        SafeStackInstallError,
        "got network fuji, chain id 31337",
      );
      expect(() => assertLocalChain("localhost", 43113n)).to.throw(
        SafeStackInstallError,
        "got network localhost, chain id 43113",
      );
      expect(() => assertLocalChain("arbitrumSepoliaFork", 421614n)).to.throw(
        SafeStackInstallError,
      );
    });

    it("ships runtime code that hashes to every pinned Safe v1.4.1 code hash", function () {
      const code = canonicalRuntimeCode(RUNTIME_FILE);
      expect([...code.keys()].sort()).to.deep.equal(
        Object.keys(SAFE_V141).sort(),
      );
      for (const [name, bytes] of code) {
        expect(ethers.keccak256(bytes)).to.equal(SAFE_V141[name].codeHash);
      }
    });

    it("refuses runtime code one byte away from the pinned hash", function () {
      const file = withRuntime((runtime) => {
        const code = runtime.safeL2Singleton;
        const last = code.slice(-2) === "00" ? "01" : "00";
        runtime.safeL2Singleton = code.slice(0, -2) + last;
      });
      expect(() => canonicalRuntimeCode(file)).to.throw(
        SafeStackInstallError,
        "runtimeCode.safeL2Singleton hashes to",
      );
    });

    it("refuses a file missing an entry", function () {
      const file = withRuntime((runtime) => {
        delete runtime.multiSendCallOnly;
      });
      expect(() => canonicalRuntimeCode(file)).to.throw(
        SafeStackInstallError,
        "runtimeCode.multiSendCallOnly is missing or not hex.",
      );
    });

    describe("on the in-process chain", function () {
      let snapshot: string;
      beforeEach(async function () {
        snapshot = (await ethers.provider.send("evm_snapshot", [])) as string;
      });
      afterEach(async function () {
        await ethers.provider.send("evm_revert", [snapshot]);
      });

      it("installs the stack the create-safes check accepts and keeps the singleton closed", async function () {
        await installSafeStack(network.name, ethers.provider, RUNTIME_FILE);
        await assertCanonicalSafeStack(ethers.provider);
        const threshold = await ethers.provider.getStorage(
          SAFE_V141.safeL2Singleton.address,
          SAFE_THRESHOLD_SLOT,
        );
        expect(BigInt(threshold)).to.equal(1n);
        const singleton = new ethers.Contract(
          SAFE_V141.safeL2Singleton.address,
          [
            "function setup(address[],uint256,address,bytes,address,address,uint256,address)",
          ],
          ethers.provider,
        );
        const [owner] = await ethers.getSigners();
        await expect(
          singleton.setup.staticCall(
            [owner.address],
            1,
            ethers.ZeroAddress,
            "0x",
            ethers.ZeroAddress,
            ethers.ZeroAddress,
            0,
            ethers.ZeroAddress,
          ),
        ).to.be.revertedWith("GS200");
      });

      it("writes nothing when the runtime file is refused", async function () {
        const file = withRuntime((runtime) => {
          runtime.fallbackHandler = "0x00";
        });
        const addresses = Object.values(SAFE_V141).map((c) => c.address);
        const before = await Promise.all(
          addresses.map((a) => ethers.provider.getCode(a)),
        );
        let refusal: unknown = null;
        try {
          await installSafeStack(network.name, ethers.provider, file);
        } catch (error) {
          refusal = error;
        }
        expect(refusal).to.be.instanceOf(SafeStackInstallError);
        expect(String(refusal)).to.include("runtimeCode.fallbackHandler");
        const after = await Promise.all(
          addresses.map((a) => ethers.provider.getCode(a)),
        );
        expect(after).to.deep.equal(before);
      });
    });
  });
});
