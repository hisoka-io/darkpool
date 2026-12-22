import { expect } from "chai";
import { existsSync, readdirSync, readFileSync } from "fs";
import { config } from "hardhat";
import { join, relative, resolve } from "path";
import { DARK_POOL_LIBRARIES } from "../../scripts/darkpool-libraries";
import { GENERATED_VERIFIERS } from "../helpers/verifiers";

// hardhat and localhost set allowUnlimitedContractSize, so a contract over the EIP-170 24,576-byte cap passes every other test and is then undeployable.
const EIP_170_LIMIT = 24576;

const ARTIFACTS = resolve(process.cwd(), "artifacts/contracts");

// Keyed by artifact path.
const BUDGETS: Record<string, number> = {
  "Poseidon/Poseidon2.sol/Poseidon2.json": 16332,
  "DarkPool.sol/DarkPool.json": 20421,
  "libraries/DarkPoolAdmin.sol/DarkPoolAdmin.json": 20947,
  "libraries/DarkPoolModules.sol/DarkPoolModules.json": 8659,
  "libraries/OutflowLedger.sol/OutflowLedger.json": 14707,
  "exit/ExitQueue.sol/ExitQueue.json": 2289,
  "governance/VerifierRegistry.sol/VerifierRegistry.json": 22913,
  "kage/KageSettlement.sol/KageSettlement.json": 3459,
};

// A generated verifier is a fixed body plus one key point (128 bytes of constants, a few less where the point has leading
// zero bytes) per statement word. Its exact bytes change with every setup, so its size is pinned to a band.
const VERIFIER_BODY = 1550;
const BYTES_PER_WORD = 125;
const VERIFIER_BAND = 150;

// Bench- and test-only harnesses: never deployed (the hash exit harness is DarkPool plus test-only entrypoints, run on
// chains without the code-size limit). Named one by one so a new oversized artifact still fails the cap check.
const BENCH_ONLY = new Set<string>([
  "test/BreakGlassCostHarness.sol/BreakGlassCostHarness.json",
  "test/hash-exit/DarkPoolHashExitHarness.sol/DarkPoolHashExitHarness.json",
]);

const WARN_RATIO = 0.95;
// DarkPool is the contract that grows with each feature; this floor keeps a later re-pin from spending its room silently.
const DARK_POOL_KEY = "DarkPool.sol/DarkPool.json";
const DARK_POOL_MIN_HEADROOM = 4096;

interface Deployed {
  key: string;
  name: string;
  bytes: number;
}

function collectDeployed(): Deployed[] {
  const found: Deployed[] = [];
  const walk = (dir: string): void => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const full = join(dir, entry.name);
      if (entry.isDirectory()) {
        walk(full);
        continue;
      }
      if (!entry.name.endsWith(".json") || entry.name.endsWith(".dbg.json")) {
        continue;
      }
      const artifact = JSON.parse(readFileSync(full, "utf8")) as {
        contractName?: string;
        deployedBytecode?: string;
      };
      const code = artifact.deployedBytecode;
      if (code === undefined || code.length <= 2) continue;
      found.push({
        key: relative(ARTIFACTS, full).split(/[\\/]/).join("/"),
        name: artifact.contractName ?? entry.name,
        bytes: (code.length - 2) / 2,
      });
    }
  };
  walk(ARTIFACTS);
  return found.filter((d) => !BENCH_ONLY.has(d.key));
}

describe("Deployed-bytecode budget (EIP-170)", function () {
  const deployed = collectDeployed();

  it("no contract exceeds the EIP-170 limit", function () {
    const over = deployed.filter((d) => d.bytes > EIP_170_LIMIT);
    expect(
      over.map((d) => `${d.key} = ${d.bytes}`),
      `over the ${EIP_170_LIMIT}-byte limit and therefore undeployable`,
    ).to.deep.equal([]);
  });

  it(`DarkPool keeps at least ${DARK_POOL_MIN_HEADROOM} bytes of EIP-170 headroom`, function () {
    const hit = deployed.find((d) => d.key === DARK_POOL_KEY);
    expect(hit, `no artifact at ${DARK_POOL_KEY}`).to.not.equal(undefined);
    expect(
      EIP_170_LIMIT - hit!.bytes,
      `DarkPool is ${hit!.bytes} bytes; move cold code into a linked library before re-pinning`,
    ).to.be.at.least(DARK_POOL_MIN_HEADROOM);
  });

  it("every bench-only exclusion names a compiled artifact", function () {
    const keys = new Set(
      readdirSync(join(ARTIFACTS, "test"), { recursive: true }).map(
        (p) => `test/${String(p).split(/[\\/]/).join("/")}`,
      ),
    );
    expect([...BENCH_ONLY].filter((k) => !keys.has(k))).to.deep.equal([]);
  });

  it("every budgeted contract is present in the artifacts", function () {
    const keys = new Set(deployed.map((d) => d.key));
    const missing = Object.keys(BUDGETS).filter((k) => !keys.has(k));
    expect(
      missing,
      "budgeted artifact missing -- run `npx hardhat compile`",
    ).to.deep.equal([]);
  });

  for (const [key, expected] of Object.entries(BUDGETS)) {
    it(`${key.split("/")[key.split("/").length - 2]}: ${expected} bytes`, function () {
      const hit = deployed.find((d) => d.key === key);
      expect(hit, `no artifact at ${key}`).to.not.equal(undefined);
      expect(
        hit!.bytes,
        `${key} deployed size moved. If the change is intended, bump this pin deliberately and say why in the ` +
          `commit message; headroom to EIP-170 is ${EIP_170_LIMIT - hit!.bytes} bytes.`,
      ).to.equal(expected);
    });
  }

  for (const { name, words } of GENERATED_VERIFIERS) {
    const floor = VERIFIER_BODY + BYTES_PER_WORD * words;
    it(`${name}: ${floor} to ${floor + VERIFIER_BAND} bytes for ${words} words`, function () {
      const hit = deployed.find(
        (d) => d.key === `verifiers/${name}.sol/${name}.json`,
      );
      expect(hit, `no artifact of ${name}`).to.not.equal(undefined);
      expect(hit!.bytes, `${name} code size left its band`).to.be.within(
        floor,
        floor + VERIFIER_BAND,
      );
    });
  }

  it("every compiler override names a source, and every generated verifier and pool library has one", function () {
    const overridden = Object.keys(config.solidity.overrides);
    expect(overridden.filter((source) => !existsSync(source))).to.deep.equal(
      [],
    );
    const tuned = [
      ...GENERATED_VERIFIERS.map((v) => `contracts/verifiers/${v.name}.sol`),
      ...Object.values(DARK_POOL_LIBRARIES),
    ];
    expect(
      tuned.filter((source) => !overridden.includes(source)),
    ).to.deep.equal([]);
  });

  it("reports anything within 5% of the limit", function () {
    const tight = deployed
      .filter((d) => d.bytes >= EIP_170_LIMIT * WARN_RATIO)
      .map(
        (d) =>
          `${d.key} = ${d.bytes} (${((d.bytes / EIP_170_LIMIT) * 100).toFixed(1)}%)`,
      );
    expect(tight).to.deep.equal([]);
  });
});
