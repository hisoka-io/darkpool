import type { HardhatUserConfig } from "hardhat/config";
import { task } from "hardhat/config";
import "@nomicfoundation/hardhat-toolbox";
import "@openzeppelin/hardhat-upgrades";
import "@nomicfoundation/hardhat-verify";
import "tsconfig-paths/register";
import * as fs from "fs";
import * as path from "path";
import { ethers } from "ethers";
import * as dotenv from "dotenv";
import { dotenvSkipped, localhostRpcUrl } from "./scripts/local-network-env";

if (!dotenvSkipped(process.env.SKIP_DOTENV)) {
  dotenv.config({ path: path.join(__dirname, ".env"), quiet: true });
}

const MAINNET_FORK_URL = process.env.MAINNET_FORK_URL;
const PRIVATE_KEY = process.env.PRIVATE_KEY || "";
const ARB_PRIV_KEY = process.env.ARB_PRIV_KEY || PRIVATE_KEY;
const ARB_SEPOLIA_RPC_URL =
  process.env.ARB_SEPOLIA_RPC_URL || "https://sepolia-rollup.arbitrum.io/rpc";
const ARBISCAN_API_KEY = process.env.ARBISCAN_API_KEY || "";
// A local anvil fork of Arbitrum Sepolia for rehearsals. Its signer never falls back to ARB_PRIV_KEY, so a
// rehearsal cannot sign with the live deployer key.
const ARB_SEPOLIA_FORK_URL =
  process.env.ARB_SEPOLIA_FORK_URL || "http://127.0.0.1:18545";
const ARB_SEPOLIA_FORK_PRIVATE_KEY =
  process.env.ARB_SEPOLIA_FORK_PRIVATE_KEY || "";

const SEPOLIA_RPC_URL =
  process.env.SEPOLIA_RPC_URL || "https://ethereum-sepolia-rpc.publicnode.com";

// Avalanche Fuji (43113) pre-freeze test build. The deployer key is read from a mode-600 file outside the repo and
// never from the environment, so it cannot reach a shell history or a process listing. The fork network signs with
// the same key so a rehearsal reproduces the live addresses; it only ever talks to a local anvil.
const FUJI_RPC_URL =
  process.env.FUJI_RPC_URL || "https://api.avax-test.network/ext/bc/C/rpc";
const FUJI_FORK_URL = process.env.FUJI_FORK_URL || "http://127.0.0.1:18546";
function fujiDeployerAccounts(): string[] {
  const file = process.env.FUJI_DEPLOYER_KEY_FILE;
  if (file === undefined || file === "") return [];
  const mode = fs.statSync(file).mode & 0o777;
  if ((mode & 0o077) !== 0) {
    throw new Error(
      `FUJI_DEPLOYER_KEY_FILE ${file} is mode ${mode.toString(8)}; restrict it to 600.`,
    );
  }
  const key = fs.readFileSync(file, "utf8").trim();
  if (!/^0x[0-9a-fA-F]{64}$/.test(key)) {
    throw new Error(
      `FUJI_DEPLOYER_KEY_FILE ${file} does not hold one 0x-prefixed 32-byte hex key.`,
    );
  }
  return [key];
}

// Validation for fork mode
if (process.env.FORK_MAINNET === "true" && !MAINNET_FORK_URL) {
  throw new Error("MAINNET_FORK_URL not set in .env but FORK_MAINNET is true");
}

function getTestFiles(dir: string): string[] {
  if (!fs.existsSync(dir)) return [];
  const stat = fs.statSync(dir);
  if (stat.isFile()) return [dir];

  const files: string[] = [];
  const list = fs.readdirSync(dir);
  for (const file of list) {
    const filePath = path.join(dir, file);
    const fileStat = fs.statSync(filePath);
    if (fileStat.isDirectory()) {
      files.push(...getTestFiles(filePath));
    } else if (file.endsWith(".test.ts")) {
      files.push(filePath);
    }
  }
  return files;
}

const FAST_TEST_DIRS = [
  "test/adversarial",
  "test/behaviors",
  "test/deploy",
  "test/integration",
  "test/kage",
  "test/keystore",
  "test/nox",
  "test/upgrade",
];
const FAST_TEST_FILES = [
  "test/merkle-tree.test.ts",
  "test/note-lib.test.ts",
  "test/poseidon-parity.test.ts",
];
// Every other directory under test/, with the suite that owns it. test:fast refuses to run while a directory is in
// neither list, so a new directory cannot drop out of every gate unnoticed.
const EXCLUDED_TEST_DIRS: Record<string, string> = {
  "test/adaptors": "mainnet-fork suite, run by test:fork",
  "test/benchmark": "env-gated gas benches, run by the CI gas guard",
  "test/helpers": "shared fixtures, no test files",
  "test/invariant": "Foundry invariants, run by test:invariant",
  "test/setup": "mocha setup file, loaded first by test:fast and test:slow",
};
// Excluded directories whose suite is not mocha, so a *.test.ts there would run nowhere.
const NO_MOCHA_DIRS = [
  "test/benchmark",
  "test/helpers",
  "test/invariant",
  "test/setup",
];

function assertTestTreeCovered(): void {
  const listed = new Set([
    ...FAST_TEST_DIRS,
    ...Object.keys(EXCLUDED_TEST_DIRS),
  ]);
  const problems: string[] = [];
  for (const entry of fs.readdirSync("test", { withFileTypes: true })) {
    const rel = `test/${entry.name}`;
    if (entry.isDirectory() && !listed.has(rel)) {
      problems.push(
        `${rel}/ is in neither FAST_TEST_DIRS nor EXCLUDED_TEST_DIRS`,
      );
    } else if (
      entry.isFile() &&
      entry.name.endsWith(".test.ts") &&
      !FAST_TEST_FILES.includes(rel)
    ) {
      problems.push(`${rel} is not in FAST_TEST_FILES`);
    }
  }
  for (const dir of NO_MOCHA_DIRS) {
    for (const f of getTestFiles(dir)) {
      problems.push(`${f} is a mocha test inside ${dir}, which no suite runs`);
    }
  }
  for (const listedPath of [...FAST_TEST_DIRS, ...FAST_TEST_FILES]) {
    if (!fs.existsSync(listedPath)) {
      problems.push(`${listedPath} is listed for test:fast but does not exist`);
    }
  }
  if (problems.length > 0) {
    throw new Error(
      `test:fast does not cover the test tree (hardhat.config.ts):\n  ${problems.join("\n  ")}`,
    );
  }
}

task("test:fast", "Runs core logic tests (no fork)")
  .addFlag("parallel", "Run tests in parallel")
  .setAction(async (args, hre) => {
    assertTestTreeCovered();
    // The setup file is loaded first so its process handlers are installed before any test executes;
    // hardhat's programmatic (serial) Mocha ignores the `mocha.require` list, so it is wired here instead.
    const setup = "test/setup/fail-on-unhandled-rejection.ts";

    let testFiles: string[] = fs.existsSync(setup) ? [setup] : [];
    for (const d of FAST_TEST_DIRS)
      testFiles = testFiles.concat(getTestFiles(d));
    testFiles = testFiles.concat(FAST_TEST_FILES);

    // Exclude heavy tests that make 100+ deposits with proof generation.
    // These need dedicated CI time (test:slow) rather than the parallel suite.
    testFiles = testFiles.filter(
      (f) => !f.includes("RootEviction") && !f.includes("NoxMixnetE2E"),
    );

    console.log(`Running ${testFiles.length} fast tests...`);
    await hre.run("test", { testFiles, parallel: !!args.parallel });
  });

task("test:nox", "Runs mixnet E2E tests (requires nox mesh running)").setAction(
  async (args, hre) => {
    const testFiles = getTestFiles("test/nox");
    console.log(`Running ${testFiles.length} nox mixnet tests...`);
    await hre.run("test", { testFiles });
  },
);

task("test:fork", "Runs adaptor tests (with mainnet fork)").setAction(
  async (args, hre) => {
    const testFiles = getTestFiles("test/adaptors");
    console.log(`Running ${testFiles.length} fork tests...`);
    await hre.run("test", { testFiles });
  },
);

task(
  "test:slow",
  "Runs proof-heavy tests excluded from the parallel fast suite (RootEviction root-history window)",
).setAction(async (args, hre) => {
  const setup = "test/setup/fail-on-unhandled-rejection.ts";
  let testFiles: string[] = fs.existsSync(setup) ? [setup] : [];
  for (const d of ["test/adversarial"])
    testFiles = testFiles.concat(
      getTestFiles(d).filter((f) => f.includes("RootEviction")),
    );
  console.log(`Running ${testFiles.length} slow tests...`);
  await hre.run("test", { testFiles });
});

// runs=1 optimizes for deploy size; the hot path wants the opposite. Anything below is runtime-tuned.
const RUNTIME_TUNED_RUNS = 1_000_000;
const solc = (runs: number) => ({
  version: "0.8.28",
  settings: {
    optimizer: { enabled: true, runs },
    evmVersion: "cancun" as const,
  },
});

// The generated Honk verifiers are the hottest code in the protocol: every action calls one. At bb 5.0's
// `--optimized` output they are ~16KB with ~8.4KB of EIP-170 headroom, so the runtime tuning that would have
// overflowed the pre-5.0 non-optimized verifiers now fits comfortably. Sizes are pinned by BytecodeBudget.
const VERIFIER_OVERRIDES = Object.fromEntries(
  [
    "DepositVerifier",
    "WithdrawVerifier",
    "TransferVerifier",
    "JoinVerifier",
    "SplitVerifier",
    "PostingVerifier",
    "KageVerifier",
    "KeystoreRegisterVerifier",
    "KeystoreRotateVerifier",
  ].map((name) => [
    `contracts/verifiers/${name}.sol`,
    solc(RUNTIME_TUNED_RUNS),
  ]),
);

const DARK_POOL_SETTINGS = {
  version: "0.8.28",
  settings: {
    optimizer: { enabled: true, runs: 100 },
    evmVersion: "cancun" as const,
  },
};

const config: HardhatUserConfig = {
  solidity: {
    compilers: [
      {
        version: "0.8.28",
        settings: {
          optimizer: { enabled: true, runs: 1 },
          evmVersion: "cancun",
        },
      },
    ],
    // Poseidon2 is a delegatecalled public library, so recompiling it at high runs shrinks the permutation gas.
    // All four Poseidon sources need the override: an internal library inherits its consumer's settings, so the
    // public Poseidon2 artifact only recompiles hot when its inlined helpers do too. Poseidon2 is also the
    // tightest contract in the repo against EIP-170, so its size is pinned by BytecodeBudget.
    overrides: {
      ...VERIFIER_OVERRIDES,
      // DarkPool is the hot-path action contract; it inherits the deploy-size-tuned runs=1 by default, and a
      // runtime-tuned override trims per-action gas within its EIP-170 budget (pinned by BytecodeBudget). runs=100
      // trades a few hundred gas per action against runs=200 for EIP-170 room; much lower runs cost per-action gas
      // faster than they save bytes. The libraries it links run the same settings as DarkPool.
      "contracts/DarkPool.sol": DARK_POOL_SETTINGS,
      "contracts/libraries/DarkPoolAdmin.sol": DARK_POOL_SETTINGS,
      "contracts/libraries/OutflowLedger.sol": DARK_POOL_SETTINGS,
      // Priced as a runtime-tuned linked library would run it; the bench reports this cost.
      "contracts/test/BreakGlassCostHarness.sol": solc(RUNTIME_TUNED_RUNS),
      // The test-only hash exit runs DarkPool's settings, as forge's profile does, so both report one gas figure.
      "contracts/test/hash-exit/HashExitLib.sol": DARK_POOL_SETTINGS,
      "contracts/test/hash-exit/DarkPoolHashExitHarness.sol":
        DARK_POOL_SETTINGS,
      "contracts/Poseidon/Poseidon2.sol": {
        version: "0.8.28",
        settings: {
          optimizer: { enabled: true, runs: 1000000 },
          evmVersion: "cancun",
        },
      },
      "contracts/Poseidon/Poseidon2Lib.sol": {
        version: "0.8.28",
        settings: {
          optimizer: { enabled: true, runs: 1000000 },
          evmVersion: "cancun",
        },
      },
      "contracts/Poseidon/LibPoseidon2Yul.sol": {
        version: "0.8.28",
        settings: {
          optimizer: { enabled: true, runs: 1000000 },
          evmVersion: "cancun",
        },
      },
      "contracts/Poseidon/Field.sol": {
        version: "0.8.28",
        settings: {
          optimizer: { enabled: true, runs: 1000000 },
          evmVersion: "cancun",
        },
      },
    },
  },
  networks: {
    hardhat: {
      allowUnlimitedContractSize: true,
      forking: {
        url: MAINNET_FORK_URL || "",
        enabled: process.env.FORK_MAINNET === "true",
      },
    },
    localhost: {
      url: localhostRpcUrl(process.env.LOCALHOST_RPC_URL),
      allowUnlimitedContractSize: true,
    },
    arbitrumSepolia: {
      url: ARB_SEPOLIA_RPC_URL,
      accounts: ARB_PRIV_KEY ? [ARB_PRIV_KEY] : [],
      chainId: 421614,
    },
    arbitrumSepoliaFork: {
      url: ARB_SEPOLIA_FORK_URL,
      accounts: ARB_SEPOLIA_FORK_PRIVATE_KEY
        ? [ARB_SEPOLIA_FORK_PRIVATE_KEY]
        : [],
      chainId: 421614,
    },
    // Ethereum Sepolia. No accounts: scripts/deploy.ts signs only with a signer supplied at run time
    // (scripts/deploy-target.ts), so no key for this network sits in any config or environment file.
    sepolia: {
      url: SEPOLIA_RPC_URL,
      accounts: [],
      chainId: 11155111,
    },
    fuji: {
      url: FUJI_RPC_URL,
      accounts: fujiDeployerAccounts(),
      chainId: 43113,
      timeout: 180000,
    },
    fujiFork: {
      url: FUJI_FORK_URL,
      accounts: fujiDeployerAccounts(),
      chainId: 43113,
    },
  },
  etherscan: {
    apiKey: {
      arbitrumSepolia: ARBISCAN_API_KEY,
      // Routescan serves Snowtrace verification without an account key.
      fuji: process.env.SNOWTRACE_API_KEY || "snowtrace",
    },
    customChains: [
      {
        network: "fuji",
        chainId: 43113,
        urls: {
          apiURL:
            "https://api.routescan.io/v2/network/testnet/evm/43113/etherscan",
          browserURL: "https://testnet.snowtrace.io",
        },
      },
    ],
  },
  mocha: {
    timeout: 120000,
  },
  typechain: {
    outDir: "typechain-types",
    target: "ethers-v6",
  },
};

task(
  "signatures",
  "List all function, event, and error signatures + selectors/topics across all contracts",
).setAction(async (_, hre) => {
  const artifactPaths = await hre.artifacts.getArtifactPaths();

  for (const artifactPath of artifactPaths) {
    const artifact = await import(artifactPath); // Dynamic import for JSON
    const { contractName, abi } = artifact;

    const functions = abi.filter((item: any) => item.type === "function");
    const events = abi.filter((item: any) => item.type === "event");
    const errors = abi.filter((item: any) => item.type === "error"); // Custom errors

    if (functions.length === 0 && events.length === 0 && errors.length === 0)
      continue;

    console.log(`\n${contractName}`);

    if (functions.length > 0) {
      console.log("  Functions:");
      for (const func of functions) {
        if (!func.name) continue; // Skip constructor, fallback, receive
        const sig = `${func.name}(${func.inputs.map((i: any) => i.type).join(",")})`;
        const selector = ethers.keccak256(ethers.toUtf8Bytes(sig)).slice(0, 10);
        console.log(`    ${sig} → ${selector}`);
      }
    }

    if (events.length > 0) {
      console.log("  Events:");
      for (const ev of events) {
        const sig = `${ev.name}(${ev.inputs.map((i: any) => i.type).join(",")})`;
        const topic = ethers.keccak256(ethers.toUtf8Bytes(sig));
        console.log(`    ${sig} → ${topic}`);
      }
    }

    if (errors.length > 0) {
      console.log("  Errors:");
      for (const err of errors) {
        const sig = `${err.name}(${err.inputs.map((i: any) => i.type).join(",")})`;
        const selector = ethers.keccak256(ethers.toUtf8Bytes(sig)).slice(0, 10); // First 4 bytes
        console.log(`    ${sig} → ${selector}`);
      }
    }
  }

  console.log("\n[OK] Done! Listed functions, events, and custom errors.");
});

export default config;
