import { expect } from "chai";
import { ethers, network } from "hardhat";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import { spawnSync } from "child_process";
import { Base8, mulPointEscalar } from "@zk-kit/baby-jubjub";
import {
  CIRCUIT_VERIFIERS,
  KAGE_MODULE_LAYOUT,
  LAUNCH_TOKENS,
  MULTISIG_CIRCUIT_IDS,
  SAFE_PROXY_CODE_HASHES,
  SAFE_SINGLETONS,
  assertFeeAssets,
  assertSafeControls,
  assertSafeSingleton,
  assertNoSafeOwnsAnother,
  assertSafeOwnersDisjoint,
  assertStakingToken,
  ForkedNetworkMetadataError,
  deploy,
  forkedChainIdFromMetadata,
  logQueryMaxBlocks,
  queryFilterChunked,
  governanceDelays,
  isTestChain,
  kageExitDelay,
  kageModuleEnabled,
  kageModuleProblems,
  kageModuleRegistration,
  launchRulesChainId,
  multisigVerifierMode,
  resolveComplianceKey,
  stakeAmounts,
  type SafeControls,
  type SafeOwnership,
} from "../../scripts/deploy";
import { assertSokaChain } from "../../scripts/deploy-soka";
import {
  checkKageModule,
  checkScheduledKageRegistration,
  readLogsInRanges,
  scheduleScanFromEnv,
  scheduledKageRegistrationProblems,
} from "../../scripts/check-kage-module";
import {
  sharedTestCeremony,
  writeTestCeremony,
} from "../helpers/complianceCeremony";

const ARBITRUM_ONE = 42161n;
const ETHEREUM = 1n;
const ARBITRUM_SEPOLIA = 421614n;
const HARDHAT = 31337n;
const UNLISTED_CHAIN = 999999n;
const BN254_FR =
  21888242871839275222246405745257275088548364400416034343698204186575808495617n;
const OTHER_TOKEN = "0x1111111111111111111111111111111111111111";
const SAFE_SENTINEL = "0x0000000000000000000000000000000000000001";
const SAFE_GUARD_SLOT = ethers.id("guard_manager.guard.address");
const SAFE_V141_L2_SINGLETON = "0x29fcB43b46531BcA003ddC8FCB67FFE91900C762";
const SAFE_V130_SINGLETON = "0xd9Db270c1B5E3Bd161E8c8503c55cEABeE709552";
const SAFE_V130_PROXY_CODE_HASH =
  "0xb89c1b3bdf2cf8827818646bce9a8f6e372885f8c55e5c07acbd307cb133b000";
const SAFE_V141_PROXY_CODE_HASH =
  "0xd7d408ebcd99b2b70be43e20253d6d92a8ea8fab29bd3be7f55b10032331fb4c";
// Proxy creation code exactly as proxyCreationCode() returns it from the v1.3.0 GnosisSafeProxyFactory
// 0xa6B71E26C5e0845f74c812102Ca7114b6a896AB2 and the v1.4.1 SafeProxyFactory 0x4e1DCf7AD4e460CfD30791CCC4F9c8a4f820ec67,
// the factories safe-global/safe-deployments lists in src/assets/v1.3.0/proxy_factory.json and
// src/assets/v1.4.1/safe_proxy_factory.json. The constructor stores its singleton argument in slot 0.
const SAFE_V130_PROXY_CREATION =
  "0x608060405234801561001057600080fd5b506040516101e63803806101e68339818101604052602081101561003357600080fd5b8101908080519060200190929190505050600073ffffffffffffffffffffffffffffffffffffffff168173ffffffffffffffffffffffffffffffffffffffff1614156100ca576040517f08c379a00000000000000000000000000000000000000000000000000000000081526004018080602001828103825260228152602001806101c46022913960400191505060405180910390fd5b806000806101000a81548173ffffffffffffffffffffffffffffffffffffffff021916908373ffffffffffffffffffffffffffffffffffffffff1602179055505060ab806101196000396000f3fe608060405273ffffffffffffffffffffffffffffffffffffffff600054167fa619486e0000000000000000000000000000000000000000000000000000000060003514156050578060005260206000f35b3660008037600080366000845af43d6000803e60008114156070573d6000fd5b3d6000f3fea2646970667358221220d1429297349653a4918076d650332de1a1068c5f3e07c5c82360c277770b955264736f6c63430007060033496e76616c69642073696e676c65746f6e20616464726573732070726f7669646564";
const SAFE_V141_PROXY_CREATION =
  "0x608060405234801561001057600080fd5b506040516101e63803806101e68339818101604052602081101561003357600080fd5b8101908080519060200190929190505050600073ffffffffffffffffffffffffffffffffffffffff168173ffffffffffffffffffffffffffffffffffffffff1614156100ca576040517f08c379a00000000000000000000000000000000000000000000000000000000081526004018080602001828103825260228152602001806101c46022913960400191505060405180910390fd5b806000806101000a81548173ffffffffffffffffffffffffffffffffffffffff021916908373ffffffffffffffffffffffffffffffffffffffff1602179055505060ab806101196000396000f3fe608060405273ffffffffffffffffffffffffffffffffffffffff600054167fa619486e0000000000000000000000000000000000000000000000000000000060003514156050578060005260206000f35b3660008037600080366000845af43d6000803e60008114156070573d6000fd5b3d6000f3fea264697066735822122003d1488ee65e08fa41e58e888a9865554c535f2c77126a82cb4c0f917f31441364736f6c63430007060033496e76616c69642073696e676c65746f6e20616464726573732070726f7669646564";
// Stands in for a Safe singleton on the in-process chain, which has none. A proxy delegatecalls it, so it reads the
// proxy's own storage: it answers selector s with the words stored from slot s + 1 on, cut to the byte length held
// in slot s, and reverts when slot s is empty. One stand-in then serves proxies with different owners.
const SAFE_SINGLETON_STAND_IN =
  "0x60003560e01c805480601057600080fd5b60005b81811015602d578060051c83016001015481526020016013565b506000f3";
// Every deploy in this file writes its record, latest pointer and secrets here, never into the package's deployments/.
const DEPLOY_DIR = fs.mkdtempSync(path.join(os.tmpdir(), "launch-chain-"));
after(function () {
  fs.rmSync(DEPLOY_DIR, { recursive: true, force: true });
});

function tokensOf(chainId: bigint): { usdc: string; weth: string } {
  const tokens = LAUNCH_TOKENS.get(chainId);
  if (tokens === undefined) throw new Error(`no row for ${chainId}`);
  return tokens;
}

function withEnv<T>(env: Record<string, string>, body: () => T): T {
  const saved: Record<string, string | undefined> = {};
  for (const [k, v] of Object.entries(env)) {
    saved[k] = process.env[k];
    if (v === "") delete process.env[k];
    else process.env[k] = v;
  }
  try {
    return body();
  } finally {
    for (const [k, v] of Object.entries(saved)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  }
}

async function withEnvAsync<T>(
  env: Record<string, string>,
  body: () => Promise<T>,
): Promise<T> {
  const saved: Record<string, string | undefined> = {};
  for (const [k, v] of Object.entries(env)) {
    saved[k] = process.env[k];
    if (v === "") delete process.env[k];
    else process.env[k] = v;
  }
  try {
    return await body();
  } finally {
    for (const [k, v] of Object.entries(saved)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  }
}

const NO_KEY_ENV = {
  COMPLIANCE_CEREMONY_FILE: "",
  COMPLIANCE_SECRET_KEY: "",
  LOCAL_TEST_COMPLIANCE_SECRET_KEY: "",
  COMPLIANCE_PUBLIC_KEY_X: "",
  COMPLIANCE_PUBLIC_KEY_Y: "",
};

function errorOf(body: () => unknown): string {
  try {
    body();
  } catch (e) {
    return e instanceof Error ? e.message : String(e);
  }
  throw new Error("expected a throw");
}

async function rejectionOf(pending: Promise<unknown>): Promise<string> {
  try {
    await pending;
  } catch (e) {
    return e instanceof Error ? e.message : String(e);
  }
  throw new Error("expected a rejection");
}

/** Runs `body` while the in-process node refuses eth_getLogs over more than `cap` blocks, as hosted providers do. */
async function withLogRangeCap<T>(
  cap: number,
  body: () => Promise<T>,
): Promise<T> {
  const provider = network.provider;
  const send = provider.send;
  provider.send = async (
    method: string,
    params?: unknown[],
  ): Promise<unknown> => {
    if (method === "eth_getLogs") {
      const [filter] = (params ?? []) as {
        fromBlock?: string;
        toBlock?: string;
      }[];
      const latest = Number(await send.call(provider, "eth_blockNumber", []));
      const block = (tag: string | undefined): number =>
        tag === undefined || tag === "latest" ? latest : Number(tag);
      const blocks = block(filter?.toBlock) - block(filter?.fromBlock) + 1;
      if (blocks > cap) {
        throw new Error(
          `eth_getLogs over ${blocks} blocks exceeds the ${cap}-block cap`,
        );
      }
    }
    return send.call(provider, method, params);
  };
  try {
    return await body();
  } finally {
    provider.send = send;
  }
}

/**
 * Runtime code that answers each listed selector with fixed ABI-encoded bytes and reverts on anything else, so a
 * Safe's owner set can be served at an address without a Safe deployment on the in-process chain.
 */
function fixedResponseCode(responses: ReadonlyMap<string, string>): string {
  const entries = [...responses].map(([selector, data]) => ({
    selector: selector.slice(2),
    data: data.slice(2),
  }));
  const hex2 = (n: number): string => n.toString(16).padStart(4, "0");
  const prologue = "60003560e01c";
  const dispatchLength = 11;
  const fallbackLength = 4;
  const caseLength = 16;
  let caseStart =
    prologue.length / 2 + entries.length * dispatchLength + fallbackLength;
  let dataStart = caseStart + entries.length * caseLength;
  let dispatch = "";
  let cases = "";
  let blobs = "";
  for (const entry of entries) {
    const length = entry.data.length / 2;
    dispatch += `8063${entry.selector}1461${hex2(caseStart)}57`;
    cases += `5b61${hex2(length)}61${hex2(dataStart)}60003961${hex2(length)}6000f3`;
    blobs += entry.data;
    caseStart += caseLength;
    dataStart += length;
  }
  return `0x${prologue}${dispatch}600080fd${cases}${blobs}`;
}

/** ABI-encoded answers to the three Safe getters the launch gate reads, by selector. */
function safeGetterResponses(
  owners: readonly string[],
  threshold: number,
  modules: readonly string[],
): Map<string, string> {
  const iface = new ethers.Interface([
    "function getOwners() view returns (address[])",
    "function getThreshold() view returns (uint256)",
    "function getModulesPaginated(address start, uint256 pageSize) view returns (address[] array, address next)",
  ]);
  const coder = ethers.AbiCoder.defaultAbiCoder();
  return new Map([
    [
      iface.getFunction("getOwners")?.selector ?? "",
      coder.encode(["address[]"], [owners]),
    ],
    [
      iface.getFunction("getThreshold")?.selector ?? "",
      coder.encode(["uint256"], [threshold]),
    ],
    [
      iface.getFunction("getModulesPaginated")?.selector ?? "",
      coder.encode(["address[]", "address"], [modules, SAFE_SENTINEL]),
    ],
  ]);
}

function safeCode(
  owners: readonly string[],
  threshold: number,
  modules: readonly string[] = [],
): string {
  return fixedResponseCode(safeGetterResponses(owners, threshold, modules));
}

async function setStorageWord(
  address: string,
  slot: bigint | string,
  word: string,
): Promise<void> {
  await ethers.provider.send("hardhat_setStorageAt", [
    address,
    ethers.toQuantity(slot),
    ethers.zeroPadValue(word, 32),
  ]);
}

/** Deploys an official proxy's creation code with `singleton` as its constructor argument; returns the proxy. */
async function deployProxy(
  creationCode: string,
  singleton: string,
): Promise<string> {
  // Not the deployer, whose nonce the forced-rules cases pin.
  const [, , , fixtureSigner] = await ethers.getSigners();
  const tx = await fixtureSigner.sendTransaction({
    data: ethers.concat([
      creationCode,
      ethers.AbiCoder.defaultAbiCoder().encode(["address"], [singleton]),
    ]),
  });
  const proxy = (await tx.wait())?.contractAddress;
  if (proxy === null || proxy === undefined) {
    throw new Error(`proxy creation ${tx.hash} created no contract`);
  }
  return ethers.getAddress(proxy);
}

/**
 * A Safe as the launch gate meets it: the official v1.4.1 SafeProxy deployed over `singleton`, which holds the
 * singleton stand-in, with the getter answers and the guard in the proxy's own storage.
 */
async function installSafe(
  owners: readonly string[],
  threshold: number,
  modules: readonly string[] = [],
  guard: string | null = null,
  singleton: string = SAFE_V141_L2_SINGLETON,
): Promise<string> {
  await ethers.provider.send("hardhat_setCode", [
    singleton,
    SAFE_SINGLETON_STAND_IN,
  ]);
  const proxy = await deployProxy(SAFE_V141_PROXY_CREATION, singleton);
  for (const [selector, data] of safeGetterResponses(
    owners,
    threshold,
    modules,
  )) {
    const base = BigInt(selector);
    const bytes = ethers.getBytes(data);
    await setStorageWord(proxy, base, ethers.toBeHex(bytes.length));
    for (let word = 0; word * 32 < bytes.length; word++) {
      await setStorageWord(
        proxy,
        base + 1n + BigInt(word),
        ethers.hexlify(bytes.slice(word * 32, word * 32 + 32)),
      );
    }
  }
  if (guard !== null) await setStorageWord(proxy, SAFE_GUARD_SLOT, guard);
  return proxy;
}

function controls(
  label: string,
  threshold: bigint,
  modules: readonly string[] = [],
  guardWord: string = ethers.ZeroHash,
  singletonWord: string = ethers.zeroPadValue(SAFE_V141_L2_SINGLETON, 32),
  codeHash: string = SAFE_V141_PROXY_CODE_HASH,
): SafeControls {
  return {
    ...ownership(
      label,
      Array.from({ length: 3 }, () => ethers.Wallet.createRandom().address),
      threshold,
    ),
    modules,
    guardWord,
    singletonWord,
    codeHash,
  };
}

const randomOwners = (n: number): string[] =>
  Array.from({ length: n }, () => ethers.Wallet.createRandom().address);

function ownership(
  label: string,
  owners: readonly string[],
  threshold: bigint,
): SafeOwnership {
  return {
    label,
    address: ethers.Wallet.createRandom().address,
    owners,
    threshold,
  };
}

describe("launch-chain rules: pure checks", function () {
  it("treats exactly the in-process chain, Arbitrum Sepolia, Sepolia and Avalanche Fuji as test chains", function () {
    for (const id of [HARDHAT, ARBITRUM_SEPOLIA, 11155111n, 43113n]) {
      expect(isTestChain(id), `${id}`).to.equal(true);
    }
    for (const id of [ETHEREUM, 10n, 8453n, ARBITRUM_ONE, 43114n]) {
      expect(isTestChain(id), `${id}`).to.equal(false);
    }
  });

  it("pins the reviewed USDC and WETH rows", function () {
    expect(Object.fromEntries(LAUNCH_TOKENS)).to.deep.equal({
      "1": {
        usdc: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
        weth: "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2",
      },
      "10": {
        usdc: "0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85",
        weth: "0x4200000000000000000000000000000000000006",
      },
      "8453": {
        usdc: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        weth: "0x4200000000000000000000000000000000000006",
      },
      "42161": {
        usdc: "0xaf88d065e77c8cC2239327C5EDb3A432268e5831",
        weth: "0x82aF49447D8a07e3bd95BD0d56f35241523fBab1",
      },
    });
  });

  describe("fee asset", function () {
    it("accepts exactly the chain's USDC off the test chains", function () {
      const { usdc, weth } = tokensOf(ARBITRUM_ONE);
      expect(() => assertFeeAssets(ARBITRUM_ONE, [usdc], weth)).to.not.throw();
      expect(() =>
        assertFeeAssets(ARBITRUM_ONE, [usdc.toLowerCase()], usdc),
      ).to.not.throw();
    });

    it("refuses the staking token as the fee asset", function () {
      const { weth } = tokensOf(ARBITRUM_ONE);
      expect(
        errorOf(() => assertFeeAssets(ARBITRUM_ONE, [weth], weth)),
      ).to.contain(`FEE_ASSETS entry ${weth} is the staking token`);
    });

    it("refuses any fee asset that is not the chain's USDC, alone or next to it", function () {
      const { usdc, weth } = tokensOf(ETHEREUM);
      expect(
        errorOf(() => assertFeeAssets(ETHEREUM, [OTHER_TOKEN], weth)),
      ).to.contain(`FEE_ASSETS entry ${OTHER_TOKEN} is not USDC`);
      expect(
        errorOf(() => assertFeeAssets(ETHEREUM, [usdc, OTHER_TOKEN], weth)),
      ).to.contain("is not USDC");
      expect(
        errorOf(() =>
          assertFeeAssets(ETHEREUM, [tokensOf(ARBITRUM_ONE).usdc], weth),
        ),
      ).to.contain("is not USDC");
      expect(errorOf(() => assertFeeAssets(ETHEREUM, [], weth))).to.contain(
        "FEE_ASSETS is empty",
      );
    });

    it("refuses a launch chain with no reviewed token row", function () {
      expect(
        errorOf(() =>
          assertFeeAssets(UNLISTED_CHAIN, [OTHER_TOKEN], OTHER_TOKEN),
        ),
      ).to.contain("has no USDC/WETH row in LAUNCH_TOKENS");
    });

    it("leaves the test chains free to use their test token for both", function () {
      expect(() =>
        assertFeeAssets(ARBITRUM_SEPOLIA, [OTHER_TOKEN], OTHER_TOKEN),
      ).to.not.throw();
    });
  });

  describe("staking token", function () {
    it("accepts the chain's WETH at 18 decimals and USDC at 6", function () {
      const { usdc, weth } = tokensOf(ARBITRUM_ONE);
      expect(() => assertStakingToken(ARBITRUM_ONE, weth, 18n)).to.not.throw();
      expect(() => assertStakingToken(ARBITRUM_ONE, usdc, 6n)).to.not.throw();
    });

    it("refuses any other token and a decimals mismatch", function () {
      const { usdc, weth } = tokensOf(ARBITRUM_ONE);
      expect(
        errorOf(() => assertStakingToken(ARBITRUM_ONE, OTHER_TOKEN, 18n)),
      ).to.contain("is neither WETH");
      expect(
        errorOf(() => assertStakingToken(ARBITRUM_ONE, usdc, 18n)),
      ).to.contain("reports 18 decimals, expected 6");
      expect(
        errorOf(() => assertStakingToken(ARBITRUM_ONE, weth, 6n)),
      ).to.contain("reports 6 decimals, expected 18");
      expect(
        errorOf(() => assertStakingToken(UNLISTED_CHAIN, OTHER_TOKEN, 18n)),
      ).to.contain("has no USDC/WETH row");
    });

    it("accepts any token on a test chain", function () {
      expect(() =>
        assertStakingToken(ARBITRUM_SEPOLIA, OTHER_TOKEN, 18n),
      ).to.not.throw();
    });
  });

  describe("stake amounts", function () {
    it("scales whole-token amounts by the staking token's decimals", function () {
      withEnv({ MIN_STAKE: "1000", MIN_STAKE_FLOOR: "250.5" }, () => {
        expect(stakeAmounts(ARBITRUM_ONE, 6n)).to.deep.equal({
          minStake: 1000_000000n,
          minStakeFloor: 250_500000n,
        });
        expect(stakeAmounts(ARBITRUM_ONE, 18n)).to.deep.equal({
          minStake: ethers.parseEther("1000"),
          minStakeFloor: ethers.parseEther("250.5"),
        });
      });
    });

    it("requires both amounts off the test chains and defaults them to one token on them", function () {
      withEnv({ MIN_STAKE: "", MIN_STAKE_FLOOR: "" }, () => {
        expect(errorOf(() => stakeAmounts(ARBITRUM_ONE, 6n))).to.contain(
          "MIN_STAKE is required on chain id 42161",
        );
        expect(stakeAmounts(ARBITRUM_SEPOLIA, 6n)).to.deep.equal({
          minStake: 1_000000n,
          minStakeFloor: 1_000000n,
        });
      });
      withEnv({ MIN_STAKE: "5", MIN_STAKE_FLOOR: "" }, () => {
        expect(errorOf(() => stakeAmounts(ETHEREUM, 18n))).to.contain(
          "MIN_STAKE_FLOOR is required",
        );
      });
    });

    it("refuses malformed, zero, over-precise and inverted amounts", function () {
      for (const [env, message] of [
        [
          { MIN_STAKE: "abc", MIN_STAKE_FLOOR: "1" },
          "must be a decimal amount",
        ],
        [
          { MIN_STAKE: "1e6", MIN_STAKE_FLOOR: "1" },
          "must be a decimal amount",
        ],
        [{ MIN_STAKE: "0", MIN_STAKE_FLOOR: "1" }, "must be positive"],
        [
          { MIN_STAKE: "1.0000001", MIN_STAKE_FLOOR: "1" },
          "more fractional digits than the staking token's 6 decimals",
        ],
        [{ MIN_STAKE: "1", MIN_STAKE_FLOOR: "2" }, "is below MIN_STAKE_FLOOR"],
      ] as const) {
        withEnv({ ...env }, () => {
          expect(
            errorOf(() => stakeAmounts(ARBITRUM_ONE, 6n)),
            message,
          ).to.contain(message);
        });
      }
    });
  });

  describe("Safe owner disjointness", function () {
    const [a, b, c, d, e, f, g] = Array.from(
      { length: 7 },
      () => ethers.Wallet.createRandom().address,
    );

    it("passes disjoint Safes", function () {
      expect(
        assertSafeOwnersDisjoint(
          ARBITRUM_ONE,
          ownership("GOV_SAFE", [a, b, c, d, e], 3n),
          ownership(
            "GUARDIAN_SAFE",
            [f, g, ethers.Wallet.createRandom().address],
            2n,
          ),
        ),
      ).to.deep.equal([]);
    });

    it("refuses a single shared owner off the test chains and names it", function () {
      const message = errorOf(() =>
        assertSafeOwnersDisjoint(
          ETHEREUM,
          ownership("GOV_SAFE", [a, b, c, d, e], 3n),
          ownership("GUARDIAN_SAFE", [e.toLowerCase(), f, g], 2n),
        ),
      );
      expect(message).to.contain(`shares owner(s) ${e}`);
      expect(message).to.contain("must have disjoint owners");
    });

    it("refuses a guardian whose owners alone meet the Gov threshold", function () {
      expect(
        errorOf(() =>
          assertSafeOwnersDisjoint(
            ARBITRUM_ONE,
            ownership("GOV_SAFE", [a, b, c, d, e], 3n),
            ownership("GUARDIAN_SAFE", [a, b, c], 2n),
          ),
        ),
      ).to.contain(`shares owner(s) ${a}, ${b}, ${c}`);
    });

    it("reports the overlap without refusing it on a test chain", function () {
      expect(
        assertSafeOwnersDisjoint(
          ARBITRUM_SEPOLIA,
          ownership("GOV_SAFE", [a, b, c, d, e], 3n),
          ownership("GUARDIAN_SAFE", [a, f, g], 2n),
        ),
      ).to.deep.equal([a]);
    });

    it("refuses a security council that shares an owner with the guardian off the test chains", function () {
      const message = errorOf(() =>
        assertSafeOwnersDisjoint(
          ETHEREUM,
          ownership("SECURITY_COUNCIL_SAFE", [a, b, c, d, e], 3n),
          ownership("GUARDIAN_SAFE", [c, f, g], 2n),
        ),
      );
      expect(message).to.contain(`GUARDIAN_SAFE`);
      expect(message).to.contain(
        `shares owner(s) ${c} with SECURITY_COUNCIL_SAFE`,
      );
    });

    it("refuses a security council that shares an owner with the Gov Safe off the test chains", function () {
      const message = errorOf(() =>
        assertSafeOwnersDisjoint(
          ETHEREUM,
          ownership("GOV_SAFE", [a, b, c, d, e], 3n),
          ownership("SECURITY_COUNCIL_SAFE", [f, g, d.toLowerCase()], 2n),
        ),
      );
      expect(message).to.contain("SECURITY_COUNCIL_SAFE");
      expect(message).to.contain(`shares owner(s) ${d} with GOV_SAFE`);
      expect(message).to.contain("must have disjoint owners");
    });

    it("passes a security council disjoint from the Gov Safe, and only reports an overlap on a test chain", function () {
      expect(
        assertSafeOwnersDisjoint(
          ARBITRUM_ONE,
          ownership("GOV_SAFE", [a, b, c, d, e], 3n),
          ownership("SECURITY_COUNCIL_SAFE", [f, g], 2n),
        ),
      ).to.deep.equal([]);
      expect(
        assertSafeOwnersDisjoint(
          ARBITRUM_SEPOLIA,
          ownership("GOV_SAFE", [a, b, c, d, e], 3n),
          ownership("SECURITY_COUNCIL_SAFE", [b, f, g], 2n),
        ),
      ).to.deep.equal([b]);
    });
  });

  describe("Safe listed as an owner of another Safe", function () {
    const [a, b, c, d, e, f] = Array.from(
      { length: 6 },
      () => ethers.Wallet.createRandom().address,
    );
    const gov = ownership("GOV_SAFE", [a, b, c], 2n);
    const guardian = ownership("GUARDIAN_SAFE", [d, e], 2n);
    const addresses = new Map([
      ["GOV_SAFE", gov.address],
      ["GUARDIAN_SAFE", guardian.address],
      ["SECURITY_COUNCIL_SAFE", ethers.Wallet.createRandom().address],
    ]);

    it("passes Safes whose owners are none of the three", function () {
      expect(
        assertNoSafeOwnsAnother(
          ETHEREUM,
          [gov, guardian, ownership("SECURITY_COUNCIL_SAFE", [f, a], 2n)],
          addresses,
        ),
      ).to.deep.equal([]);
    });

    it("refuses a council that lists the Gov Safe as an owner off the test chains", function () {
      const council = ownership(
        "SECURITY_COUNCIL_SAFE",
        [gov.address.toLowerCase(), e, f],
        2n,
      );
      const message = errorOf(() =>
        assertNoSafeOwnsAnother(ETHEREUM, [gov, guardian, council], addresses),
      );
      expect(message).to.contain("GOV_SAFE owns SECURITY_COUNCIL_SAFE");
      expect(message).to.contain("no Safe may list");
    });

    it("reports a nested Safe owner without refusing it on a test chain", function () {
      const council = ownership(
        "SECURITY_COUNCIL_SAFE",
        [guardian.address, f],
        2n,
      );
      expect(
        assertNoSafeOwnsAnother(
          ARBITRUM_SEPOLIA,
          [gov, guardian, council],
          addresses,
        ),
      ).to.deep.equal(["GUARDIAN_SAFE owns SECURITY_COUNCIL_SAFE"]);
    });
  });

  describe("Safe controls", function () {
    const moduleAddr = ethers.Wallet.createRandom().address;
    const guardAddr = ethers.Wallet.createRandom().address;
    const guardWord = ethers.zeroPadValue(guardAddr, 32);

    it("passes a Safe with a threshold of 2 or more, no module and no guard", function () {
      expect(
        assertSafeControls(ARBITRUM_ONE, controls("GOV_SAFE", 3n)),
      ).to.deep.equal([]);
      expect(
        assertSafeControls(ETHEREUM, controls("GUARDIAN_SAFE", 2n)),
      ).to.deep.equal([]);
    });

    it("refuses a 1-of-N Safe off the test chains", function () {
      const message = errorOf(() =>
        assertSafeControls(ARBITRUM_ONE, controls("GOV_SAFE", 1n)),
      );
      expect(message).to.contain("threshold 1-of-3 is below 2");
      expect(message).to.contain(
        "a launch Safe needs a threshold of at least 2, no module and no guard",
      );
    });

    it("refuses a Safe with an enabled module off the test chains", function () {
      expect(
        errorOf(() =>
          assertSafeControls(
            ETHEREUM,
            controls("GUARDIAN_SAFE", 2n, [moduleAddr]),
          ),
        ),
      ).to.contain(`module(s) enabled: ${moduleAddr}`);
    });

    it("refuses a Safe with a guard set off the test chains", function () {
      expect(
        errorOf(() =>
          assertSafeControls(
            ARBITRUM_ONE,
            controls("GOV_SAFE", 3n, [], guardWord),
          ),
        ),
      ).to.contain(`guard ${guardAddr.toLowerCase()} is set`);
    });

    it("refuses a guard word with only its high bytes set", function () {
      const highOnly = `0x01${"00".repeat(31)}`;
      expect(
        errorOf(() =>
          assertSafeControls(
            ARBITRUM_ONE,
            controls("GOV_SAFE", 3n, [], highOnly),
          ),
        ),
      ).to.contain("is set");
    });

    it("reports every problem without refusing on a test chain", function () {
      expect(
        assertSafeControls(
          ARBITRUM_SEPOLIA,
          controls("GUARDIAN_SAFE", 1n, [moduleAddr], guardWord),
        ),
      ).to.deep.equal([
        "threshold 1-of-3 is below 2",
        `module(s) enabled: ${moduleAddr}`,
        `guard ${guardAddr.toLowerCase()} is set`,
      ]);
    });
  });

  describe("Safe proxy and singleton", function () {
    const singletonWord = (address: string): string =>
      ethers.zeroPadValue(address, 32);
    const withSingleton = (
      word: string,
      codeHash: string = SAFE_V141_PROXY_CODE_HASH,
    ): SafeControls =>
      controls("GOV_SAFE", 3n, [], ethers.ZeroHash, word, codeHash);
    const listedWord = singletonWord(SAFE_V141_L2_SINGLETON);

    it("lists exactly the reviewed v1.3.0 and v1.4.1 singletons", function () {
      expect([...SAFE_SINGLETONS.keys()]).to.deep.equal([
        "0xd9Db270c1B5E3Bd161E8c8503c55cEABeE709552",
        "0x69f4D1788e39c87893C980c06EdF4b7f686e2938",
        "0x3E5c63644E683549055b9Be8653de26E0B4CD36E",
        "0xfb1bffC9d739B8D520DaF37dF666da4C687191EA",
        "0x41675C099F32341bf84BFc5382aF534df5C7461a",
        "0x29fcB43b46531BcA003ddC8FCB67FFE91900C762",
      ]);
    });

    it("lists exactly the reviewed v1.3.0 and v1.4.1 proxy runtimes", function () {
      expect([...SAFE_PROXY_CODE_HASHES]).to.deep.equal([
        [SAFE_V130_PROXY_CODE_HASH, "v1.3.0 GnosisSafeProxy"],
        [SAFE_V141_PROXY_CODE_HASH, "v1.4.1 SafeProxy"],
      ]);
    });

    it("accepts either official proxy over every official singleton off the test chains", function () {
      for (const [codeHash, proxy] of SAFE_PROXY_CODE_HASHES) {
        for (const [address, singleton] of SAFE_SINGLETONS) {
          for (const chain of [ETHEREUM, ARBITRUM_ONE]) {
            expect(
              assertSafeSingleton(
                chain,
                withSingleton(singletonWord(address), codeHash),
              ),
            ).to.deep.equal({ proxy, singleton });
          }
        }
      }
    });

    it("refuses a contract whose slot 0 is empty or an unreviewed address off the test chains", function () {
      const imposter = ethers.Wallet.createRandom().address;
      for (const word of [ethers.ZeroHash, singletonWord(imposter)]) {
        const message = errorOf(() =>
          assertSafeSingleton(ARBITRUM_ONE, withSingleton(word)),
        );
        expect(message).to.contain(
          `has storage slot 0 ${word}, which is not an official Safe v1.3.0 or v1.4.1 singleton`,
        );
        expect(message).to.not.contain("proxy (SAFE_PROXY_CODE_HASHES)");
      }
    });

    it("refuses code that is not an official Safe proxy off the test chains, whatever slot 0 holds", function () {
      const getterCode = ethers.keccak256(safeCode(randomOwners(3), 2));
      const delegatedEoa = ethers.keccak256(
        ethers.concat(["0xef0100", SAFE_V141_L2_SINGLETON]),
      );
      for (const codeHash of [getterCode, delegatedEoa]) {
        const message = errorOf(() =>
          assertSafeSingleton(ETHEREUM, withSingleton(listedWord, codeHash)),
        );
        expect(message).to.contain(
          `has runtime code hash ${codeHash}, which is not an official Safe v1.3.0 or v1.4.1 proxy`,
        );
        expect(message).to.not.contain("singleton (SAFE_SINGLETONS)");
      }
      expect(
        errorOf(() =>
          assertSafeSingleton(
            ARBITRUM_ONE,
            withSingleton(ethers.ZeroHash, getterCode),
          ),
        ),
      ).to.contain(
        `proxy (SAFE_PROXY_CODE_HASHES) and has storage slot 0 ${ethers.ZeroHash}`,
      );
    });

    it("refuses a slot 0 word with bytes above the address set", function () {
      const dirty = `0x01${"00".repeat(11)}${SAFE_V141_L2_SINGLETON.slice(2)}`;
      expect(
        errorOf(() => assertSafeSingleton(ETHEREUM, withSingleton(dirty))),
      ).to.contain("is not an official Safe");
    });

    it("leaves an unreviewed proxy or singleton to the operator on a test chain", function () {
      expect(
        assertSafeSingleton(ARBITRUM_SEPOLIA, withSingleton(ethers.ZeroHash)),
      ).to.equal(null);
      expect(
        assertSafeSingleton(
          ARBITRUM_SEPOLIA,
          withSingleton(listedWord, ethers.ZeroHash),
        ),
      ).to.equal(null);
    });
  });

  describe("FORCE_LAUNCH_RULES", function () {
    const FORCED = { FORCE_LAUNCH_RULES: "1" };
    const UNFORCED = { FORCE_LAUNCH_RULES: "" };
    const [a, b, c, d, e, f] = Array.from(
      { length: 6 },
      () => ethers.Wallet.createRandom().address,
    );

    it("takes the in-process chain off the test chains only when set to 1", function () {
      withEnv(UNFORCED, () => expect(isTestChain(HARDHAT)).to.equal(true));
      withEnv(FORCED, () => {
        expect(isTestChain(HARDHAT)).to.equal(false);
        expect(isTestChain(ARBITRUM_SEPOLIA)).to.equal(true);
        expect(isTestChain(ARBITRUM_ONE)).to.equal(false);
      });
      for (const raw of ["true", "yes", "0"]) {
        withEnv({ FORCE_LAUNCH_RULES: raw }, () => {
          expect(errorOf(() => isTestChain(HARDHAT))).to.contain(
            `FORCE_LAUNCH_RULES=${raw} must be "1" or unset`,
          );
        });
      }
    });

    it("makes chain 31337 refuse every launch-chain rule it otherwise relaxes", function () {
      const refusals: [string, () => unknown, string][] = [
        [
          "fee asset",
          () => assertFeeAssets(HARDHAT, [OTHER_TOKEN], OTHER_TOKEN),
          "chain id 31337 has no USDC/WETH row",
        ],
        [
          "staking token",
          () => assertStakingToken(HARDHAT, OTHER_TOKEN, 6n),
          "chain id 31337 has no USDC/WETH row",
        ],
        [
          "stake amounts",
          () =>
            withEnv({ MIN_STAKE: "", MIN_STAKE_FLOOR: "" }, () =>
              stakeAmounts(HARDHAT, 6n),
            ),
          "MIN_STAKE is required on chain id 31337",
        ],
        [
          "Safe owners",
          () =>
            assertSafeOwnersDisjoint(
              HARDHAT,
              ownership("GOV_SAFE", [a, b, c], 2n),
              ownership("GUARDIAN_SAFE", [a, d, e], 2n),
            ),
          "must have disjoint owners",
        ],
        [
          "Safe threshold",
          () => assertSafeControls(HARDHAT, controls("GOV_SAFE", 1n)),
          "threshold 1-of-3 is below 2",
        ],
        [
          "Safe module",
          () => assertSafeControls(HARDHAT, controls("GOV_SAFE", 3n, [f])),
          `module(s) enabled: ${f}`,
        ],
        [
          "Safe singleton",
          () =>
            assertSafeSingleton(
              HARDHAT,
              controls("GOV_SAFE", 3n, [], ethers.ZeroHash, ethers.ZeroHash),
            ),
          "is not an official Safe v1.3.0 or v1.4.1 singleton",
        ],
        [
          "Safe proxy code",
          () =>
            assertSafeSingleton(
              HARDHAT,
              controls(
                "GOV_SAFE",
                3n,
                [],
                ethers.ZeroHash,
                ethers.zeroPadValue(SAFE_V141_L2_SINGLETON, 32),
                ethers.keccak256(safeCode([a, b], 2)),
              ),
            ),
          "is not an official Safe v1.3.0 or v1.4.1 proxy",
        ],
        [
          "multisig verifiers",
          () =>
            withEnv({ MULTISIG_VERIFIERS: "real" }, () =>
              multisigVerifierMode(HARDHAT),
            ),
          "MULTISIG_VERIFIERS=real is refused on chain id 31337",
        ],
        [
          "Kage module",
          () =>
            withEnv({ KAGE_MODULE: "on" }, () => kageModuleEnabled(HARDHAT)),
          "KAGE_MODULE=on is refused on chain id 31337",
        ],
        [
          "bare compliance public key",
          () =>
            withEnv(
              {
                ...NO_KEY_ENV,
                COMPLIANCE_PUBLIC_KEY_X: Base8[0].toString(),
                COMPLIANCE_PUBLIC_KEY_Y: Base8[1].toString(),
              },
              () => resolveComplianceKey(HARDHAT, true),
            ),
          "takes the compliance key from a DKG ceremony transcript (COMPLIANCE_CEREMONY_FILE) only",
        ],
        [
          "governance delay",
          () =>
            withEnv(
              {
                TIMELOCK_MIN_DELAY_SECS: "0",
                ALLOW_SHORT_GOVERNANCE_DELAY: "1",
              },
              () => governanceDelays(HARDHAT),
            ),
          "ALLOW_SHORT_GOVERNANCE_DELAY=1 is refused on chain id 31337",
        ],
        [
          "SOKA",
          () => assertSokaChain(HARDHAT),
          "refusing to deploy it on chain id 31337",
        ],
      ];
      for (const [name, check, message] of refusals) {
        withEnv(UNFORCED, () => {
          expect(check, `${name} unforced`).to.not.throw();
        });
        withEnv(FORCED, () => {
          expect(errorOf(check), `${name} forced`).to.contain(message);
        });
      }
    });

    it("evaluates a forced rehearsal for the forked launch chain and keeps 31337 otherwise", function () {
      withEnv(UNFORCED, () => {
        expect(launchRulesChainId(HARDHAT, ARBITRUM_ONE)).to.equal(HARDHAT);
      });
      withEnv(FORCED, () => {
        expect(launchRulesChainId(HARDHAT, ARBITRUM_ONE)).to.equal(
          ARBITRUM_ONE,
        );
        expect(launchRulesChainId(HARDHAT, UNLISTED_CHAIN)).to.equal(
          UNLISTED_CHAIN,
        );
        expect(launchRulesChainId(HARDHAT, null)).to.equal(HARDHAT);
        expect(launchRulesChainId(HARDHAT, ARBITRUM_SEPOLIA)).to.equal(HARDHAT);
        expect(launchRulesChainId(ARBITRUM_SEPOLIA, ARBITRUM_ONE)).to.equal(
          ARBITRUM_SEPOLIA,
        );
        const { usdc, weth } = tokensOf(ARBITRUM_ONE);
        const rules = launchRulesChainId(HARDHAT, ARBITRUM_ONE);
        expect(() => assertFeeAssets(rules, [usdc], weth)).to.not.throw();
        expect(() => assertStakingToken(rules, weth, 18n)).to.not.throw();
      });
    });
  });

  describe("chunked log queries", function () {
    // A provider that, like Avalanche Fuji's public RPC, refuses any range wider than its cap.
    function cappedContract(cap: number, logs: number[]) {
      const windows: [number, number][] = [];
      return {
        windows,
        async queryFilter(
          _filter: never,
          from: number,
          to: number,
        ): Promise<number[]> {
          if (to - from + 1 > cap) {
            throw new Error(
              `block range too large: exceeds the maximum of ${cap} blocks`,
            );
          }
          windows.push([from, to]);
          return logs.filter((b) => b >= from && b <= to);
        },
      };
    }

    it("reads a range wider than the provider cap in windows that each fit it", async function () {
      const contract = cappedContract(100, [5, 150, 250, 301]);
      const events = await queryFilterChunked(contract, "f", 1, 301, 100);
      expect(events).to.deep.equal([5, 150, 250, 301]);
      expect(contract.windows).to.deep.equal([
        [1, 100],
        [101, 200],
        [201, 300],
        [301, 301],
      ]);
    });

    it("reads an empty range with no query and a one-block range with one", async function () {
      const contract = cappedContract(100, [7]);
      expect(await queryFilterChunked(contract, "f", 8, 7, 100)).to.deep.equal(
        [],
      );
      expect(await queryFilterChunked(contract, "f", 7, 7, 100)).to.deep.equal([
        7,
      ]);
      expect(contract.windows).to.deep.equal([[7, 7]]);
    });

    it("defaults to 100-block windows and refuses a malformed LOG_QUERY_MAX_BLOCKS", function () {
      withEnv({ LOG_QUERY_MAX_BLOCKS: "" }, () =>
        expect(logQueryMaxBlocks()).to.equal(100),
      );
      withEnv({ LOG_QUERY_MAX_BLOCKS: "2000" }, () =>
        expect(logQueryMaxBlocks()).to.equal(2000),
      );
      for (const bad of ["0", "-5", "1.5", "lots"]) {
        withEnv({ LOG_QUERY_MAX_BLOCKS: bad }, () =>
          expect(() => logQueryMaxBlocks()).to.throw(
            "must be a positive integer block count",
          ),
        );
      }
    });
  });

  describe("forked chain id from hardhat_metadata", function () {
    const BASE = 8453n;

    it("reads an absent forkedNetwork (Hardhat, unforked) as no fork", function () {
      expect(forkedChainIdFromMetadata({ chainId: 31337 })).to.equal(null);
    });

    it("reads a null forkedNetwork (anvil, unforked) as no fork", function () {
      expect(
        forkedChainIdFromMetadata({ chainId: 31337, forkedNetwork: null }),
      ).to.equal(null);
    });

    it("returns the forked chain id", function () {
      expect(
        forkedChainIdFromMetadata({
          chainId: 31337,
          forkedNetwork: { chainId: 8453, forkBlockNumber: 1 },
        }),
      ).to.equal(BASE);
    });

    it("reads null or non-object metadata as no fork", function () {
      expect(forkedChainIdFromMetadata(null)).to.equal(null);
      expect(forkedChainIdFromMetadata(undefined)).to.equal(null);
      expect(forkedChainIdFromMetadata("hardhat")).to.equal(null);
    });

    it("refuses a forkedNetwork without a positive integer chainId", function () {
      for (const forkedNetwork of [
        {},
        { chainId: "8453" },
        { chainId: 8453.5 },
        { chainId: -1 },
        { chainId: 0 },
        { chainId: null },
        8453,
      ]) {
        expect(
          () => forkedChainIdFromMetadata({ forkedNetwork }),
          JSON.stringify(forkedNetwork),
        ).to.throw(ForkedNetworkMetadataError, "forkedNetwork is malformed");
      }
    });
  });

  describe("multisig verifier slots", function () {
    it("ships the reverting stub off the test chains and refuses the real verifiers there", function () {
      withEnv({ MULTISIG_VERIFIERS: "" }, () => {
        expect(multisigVerifierMode(ARBITRUM_ONE)).to.equal("stub");
        expect(multisigVerifierMode(ETHEREUM)).to.equal("stub");
      });
      withEnv({ MULTISIG_VERIFIERS: "stub" }, () => {
        expect(multisigVerifierMode(ARBITRUM_ONE)).to.equal("stub");
      });
      withEnv({ MULTISIG_VERIFIERS: "real" }, () => {
        expect(errorOf(() => multisigVerifierMode(ARBITRUM_ONE))).to.contain(
          "MULTISIG_VERIFIERS=real is refused on chain id 42161",
        );
      });
    });

    it("defaults to the real verifiers on a test chain and can rehearse the stub there", function () {
      withEnv({ MULTISIG_VERIFIERS: "" }, () => {
        expect(multisigVerifierMode(HARDHAT)).to.equal("real");
      });
      withEnv({ MULTISIG_VERIFIERS: "stub" }, () => {
        expect(multisigVerifierMode(ARBITRUM_SEPOLIA)).to.equal("stub");
      });
      withEnv({ MULTISIG_VERIFIERS: "yes" }, () => {
        expect(errorOf(() => multisigVerifierMode(HARDHAT))).to.contain(
          'must be "stub" or "real"',
        );
      });
    });

    it("maps the stub onto exactly the four multisig circuit ids", function () {
      expect(
        [...MULTISIG_CIRCUIT_IDS].map((id) => CIRCUIT_VERIFIERS[id].key),
      ).to.deep.equal([
        "withdrawMultisigVerifier",
        "transferMultisigVerifier",
        "splitMultisigVerifier",
        "joinMultisigVerifier",
      ]);
    });
  });

  describe("compliance key source", function () {
    const pk = mulPointEscalar(Base8, 123456789n);

    it("takes a DKG ceremony transcript, and nothing else, on a launch chain", async function () {
      const { file, run } = await writeTestCeremony(ARBITRUM_ONE);
      withEnv({ ...NO_KEY_ENV, COMPLIANCE_CEREMONY_FILE: file }, () => {
        const key = resolveComplianceKey(ARBITRUM_ONE, false);
        expect(key.source).to.equal("ceremony");
        expect(key.pk).to.deep.equal([...run.transcript.complianceKey]);
        expect(key.ceremony?.sha256).to.equal(run.digest);
      });
      for (const env of [
        NO_KEY_ENV,
        {
          ...NO_KEY_ENV,
          COMPLIANCE_PUBLIC_KEY_X: pk[0].toString(),
          COMPLIANCE_PUBLIC_KEY_Y: `0x${pk[1].toString(16)}`,
        },
      ]) {
        withEnv(env, () => {
          expect(
            errorOf(() => resolveComplianceKey(ARBITRUM_ONE, false)),
          ).to.contain(
            "takes the compliance key from a DKG ceremony transcript (COMPLIANCE_CEREMONY_FILE) only",
          );
        });
      }
    });

    it("refuses a compliance secret on every chain and writes no key of its own", function () {
      for (const chainId of [ETHEREUM, ARBITRUM_SEPOLIA, HARDHAT]) {
        withEnv({ ...NO_KEY_ENV, COMPLIANCE_SECRET_KEY: "7" }, () => {
          expect(errorOf(() => resolveComplianceKey(chainId, true))).to.contain(
            "COMPLIANCE_SECRET_KEY is not read",
          );
        });
      }
      withEnv(NO_KEY_ENV, () => {
        expect(
          errorOf(() => resolveComplianceKey(ARBITRUM_SEPOLIA, false)),
        ).to.contain(
          "No compliance key source. Run scripts/compliance-ceremony.ts",
        );
      });
    });

    it("still takes a bare public key on a test chain", function () {
      withEnv(
        {
          ...NO_KEY_ENV,
          COMPLIANCE_PUBLIC_KEY_X: pk[0].toString(),
          COMPLIANCE_PUBLIC_KEY_Y: pk[1].toString(),
        },
        () => {
          const key = resolveComplianceKey(ARBITRUM_SEPOLIA, false);
          expect(key.source).to.equal("public-key");
          expect(key.ceremony).to.equal(null);
          expect(key.pk).to.deep.equal(pk);
        },
      );
    });

    it("refuses a ceremony file that is missing or not a transcript", function () {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bad-ceremony-"));
      const garbage = path.join(dir, "garbage.json");
      fs.writeFileSync(garbage, JSON.stringify({ kind: "something-else" }));
      try {
        for (const [file, message] of [
          [path.join(dir, "absent.json"), "cannot be read"],
          [garbage, "is not a compliance ceremony transcript"],
        ] as const) {
          withEnv({ ...NO_KEY_ENV, COMPLIANCE_CEREMONY_FILE: file }, () => {
            expect(
              errorOf(() => resolveComplianceKey(ARBITRUM_ONE, false)),
            ).to.contain(message);
          });
        }
      } finally {
        fs.rmSync(dir, { recursive: true, force: true });
      }
    });

    it("refuses points off the curve, the identity, a low-order point and out-of-field coordinates", function () {
      for (const [x, y, message] of [
        [
          pk[0].toString(),
          (pk[1] + 1n).toString(),
          "not on the BabyJubJub curve",
        ],
        ["0", "1", "is the identity point"],
        [
          "0",
          (BN254_FR - 1n).toString(),
          "not in the BabyJubJub prime-order subgroup",
        ],
        [BN254_FR.toString(), "1", "outside the BN254 scalar field"],
        ["-5", "1", "outside the BN254 scalar field"],
        ["0xzz", "1", "unsigned decimal or 0x-hex integer"],
      ] as const) {
        withEnv(
          {
            ...NO_KEY_ENV,
            COMPLIANCE_PUBLIC_KEY_X: x,
            COMPLIANCE_PUBLIC_KEY_Y: y,
          },
          () => {
            expect(
              errorOf(() => resolveComplianceKey(ARBITRUM_SEPOLIA, false)),
              message,
            ).to.contain(message);
          },
        );
      }
    });

    it("refuses half a public key and a public key next to another source", function () {
      withEnv(
        { ...NO_KEY_ENV, COMPLIANCE_PUBLIC_KEY_X: pk[0].toString() },
        () => {
          expect(
            errorOf(() => resolveComplianceKey(ARBITRUM_SEPOLIA, false)),
          ).to.contain(
            "Set both COMPLIANCE_PUBLIC_KEY_X and COMPLIANCE_PUBLIC_KEY_Y",
          );
        },
      );
      withEnv(
        {
          ...NO_KEY_ENV,
          COMPLIANCE_PUBLIC_KEY_X: pk[0].toString(),
          COMPLIANCE_PUBLIC_KEY_Y: pk[1].toString(),
          LOCAL_TEST_COMPLIANCE_SECRET_KEY: "7",
        },
        () => {
          expect(errorOf(() => resolveComplianceKey(HARDHAT, true))).to.contain(
            "not both",
          );
        },
      );
    });
  });

  describe("Kage module flag", function () {
    it("defaults off, and refuses on off the test chains while the launch is parked", function () {
      withEnv({ KAGE_MODULE: "" }, () => {
        expect(kageModuleEnabled(ARBITRUM_ONE)).to.equal(false);
        expect(kageModuleEnabled(HARDHAT)).to.equal(false);
      });
      withEnv({ KAGE_MODULE: "off" }, () => {
        expect(kageModuleEnabled(ETHEREUM)).to.equal(false);
      });
      withEnv({ KAGE_MODULE: "on" }, () => {
        expect(kageModuleEnabled(ARBITRUM_SEPOLIA)).to.equal(true);
        expect(errorOf(() => kageModuleEnabled(ARBITRUM_ONE))).to.contain(
          "KAGE_MODULE=on is refused on chain id 42161",
        );
      });
      withEnv({ KAGE_MODULE: "true" }, () => {
        expect(errorOf(() => kageModuleEnabled(HARDHAT))).to.contain(
          'must be "on" or "off"',
        );
      });
    });

    it("defaults the solver exit delay to 7 days and refuses one below a day", function () {
      withEnv({ KAGE_EXIT_DELAY_SECS: "" }, () => {
        expect(kageExitDelay()).to.equal(604800n);
      });
      withEnv({ KAGE_EXIT_DELAY_SECS: "86400" }, () => {
        expect(kageExitDelay()).to.equal(86400n);
      });
      withEnv({ KAGE_EXIT_DELAY_SECS: "86399" }, () => {
        expect(errorOf(() => kageExitDelay())).to.contain(
          "below the registry minimum of 86400s",
        );
      });
      withEnv({ KAGE_EXIT_DELAY_SECS: "1d" }, () => {
        expect(errorOf(() => kageExitDelay())).to.contain(
          "unsigned decimal number of seconds",
        );
      });
    });

    it("encodes the registration as (2 spends, 4 outputs, 0 extras, maxPast 0, maxFuture unbounded)", function () {
      const [pool, settlement, verifier] = Array.from(
        { length: 3 },
        () => ethers.Wallet.createRandom().address,
      );
      const call = kageModuleRegistration(pool, settlement, verifier);
      expect(call.target).to.equal(pool);
      expect(call.value).to.equal("0");
      const iface = new ethers.Interface([
        "function registerSettlementModule(address,address,uint8,uint8,uint8,uint32,uint32)",
      ]);
      const args = iface.decodeFunctionData(
        "registerSettlementModule",
        call.data,
      );
      expect([...args]).to.deep.equal([
        settlement,
        verifier,
        2n,
        4n,
        0n,
        0n,
        2n ** 32n - 1n,
      ]);
      expect(KAGE_MODULE_LAYOUT).to.deep.equal({
        nullifierCount: 2n,
        outputCount: 4n,
        extraCount: 0n,
        maxPast: 0n,
        maxFuture: 4294967295n,
      });
    });
  });

  describe("Kage schedule log search", function () {
    it("reads a block range in requests no longer than the configured block count, oldest first", async function () {
      const requests: [number, number][] = [];
      const read = async (from: number, to: number): Promise<number[]> => {
        requests.push([from, to]);
        if (to - from + 1 > 4) throw new Error("range over the cap");
        return Array.from({ length: to - from + 1 }, (_, i) => from + i);
      };
      expect(await readLogsInRanges(5, 27, 4, read)).to.deep.equal(
        Array.from({ length: 23 }, (_, i) => 5 + i),
      );
      expect(requests).to.deep.equal([
        [5, 8],
        [9, 12],
        [13, 16],
        [17, 20],
        [21, 24],
        [25, 27],
      ]);
      requests.length = 0;
      expect(await readLogsInRanges(7, 7, 4, read)).to.deep.equal([7]);
      expect(requests).to.deep.equal([[7, 7]]);
    });

    it("names the range a capped provider refuses, and refuses an empty or inverted search", async function () {
      let reads = 0;
      const capped = async (from: number, to: number): Promise<number[]> => {
        // A search that never advances would otherwise spin without yielding to the test timeout.
        reads += 1;
        if (reads > 100) throw new Error(`read ${reads} times`);
        if (to - from + 1 > 10) {
          throw new Error("query exceeds max block range 10");
        }
        return [];
      };
      expect(await rejectionOf(readLogsInRanges(0, 99, 50, capped))).to.equal(
        "eth_getLogs over blocks 0..49 failed (50 blocks per request; lower LOG_RANGE_BLOCKS if the provider " +
          "caps the range): query exceeds max block range 10",
      );
      for (const size of [0, 2.5, Number.NaN]) {
        reads = 0;
        expect(
          await rejectionOf(readLogsInRanges(0, 99, size, capped)),
        ).to.contain(
          `log range ${size} must be a positive whole number of blocks`,
        );
      }
      expect(await rejectionOf(readLogsInRanges(10, 9, 5, capped))).to.contain(
        "log search starts at block 10, above its end block 9",
      );
    });

    it("takes the search start and request size from the environment, defaulting to the record and 10000 blocks", function () {
      withEnv({ KAGE_SCHEDULE_FROM_BLOCK: "", LOG_RANGE_BLOCKS: "" }, () => {
        expect(scheduleScanFromEnv()).to.deep.equal({
          fromBlock: null,
          rangeBlocks: 10000,
        });
      });
      withEnv(
        { KAGE_SCHEDULE_FROM_BLOCK: "123", LOG_RANGE_BLOCKS: "2000" },
        () => {
          expect(scheduleScanFromEnv()).to.deep.equal({
            fromBlock: 123,
            rangeBlocks: 2000,
          });
        },
      );
      for (const raw of ["0", "-5", "1.5", "1e3", "abc"]) {
        withEnv({ KAGE_SCHEDULE_FROM_BLOCK: "", LOG_RANGE_BLOCKS: raw }, () => {
          expect(errorOf(scheduleScanFromEnv)).to.contain(
            `LOG_RANGE_BLOCKS=${raw} must be a whole number of at least 1`,
          );
        });
      }
      withEnv({ KAGE_SCHEDULE_FROM_BLOCK: "-1", LOG_RANGE_BLOCKS: "" }, () => {
        expect(errorOf(scheduleScanFromEnv)).to.contain(
          "KAGE_SCHEDULE_FROM_BLOCK=-1 must be a whole number of at least 0",
        );
      });
      for (const name of ["KAGE_SCHEDULE_FROM_BLOCK", "LOG_RANGE_BLOCKS"]) {
        for (const raw of ["1.5", "1e3", "abc", "99999999999999999999"]) {
          withEnv(
            { KAGE_SCHEDULE_FROM_BLOCK: "", LOG_RANGE_BLOCKS: "", [name]: raw },
            () => {
              expect(errorOf(scheduleScanFromEnv)).to.contain(
                `${name}=${raw} must be a whole number`,
              );
            },
          );
        }
      }
    });
  });

  it("refuses to deploy SOKA off the test chains", function () {
    for (const id of [ETHEREUM, ARBITRUM_ONE, 43114n]) {
      expect(errorOf(() => assertSokaChain(id))).to.contain(
        `refusing to deploy it on chain id ${id}`,
      );
    }
    for (const id of [HARDHAT, ARBITRUM_SEPOLIA, 11155111n]) {
      expect(() => assertSokaChain(id)).to.not.throw();
    }
  });
});

interface LaunchRecord {
  contracts: Record<string, string>;
  compliance: {
    source: string;
    publicKeyX: string;
    publicKeyY: string;
    ceremony: {
      transcriptFile: string;
      transcriptSha256: string;
      threshold: number;
      committeeSize: number;
    } | null;
  };
  multisigVerifiers: string;
  vkHashes: Record<string, string>;
  staking: {
    token: string;
    decimals: number;
    minStake: string;
    minStakeFloor: string;
  };
  verifierSlots: {
    circuitId: number;
    verifier: string;
    address: string;
    codeHash: string;
    vkHash: string | null;
  }[];
  governance: {
    timelock: string;
    securityCouncilSafe: string;
    safeOwners: Record<string, { owners: string[]; threshold: number }>;
  };
  kage: {
    registry: string;
    settlement: string;
    verifier: string;
    stakingToken: string;
    stakingTokenDecimals: number;
    minStake: string;
    minStakeFloor: string;
    exitDelaySeconds: number;
    eip712Domain: {
      name: string;
      version: string;
      chainId: number;
      verifyingContract: string;
    };
    settlementTypehash: string;
    moduleLayout: Record<string, number>;
    moduleRegistration: { target: string; value: string; data: string };
  } | null;
}

const COMPLIANCE_SOURCE_VARS = [
  "COMPLIANCE_CEREMONY_FILE",
  "COMPLIANCE_PUBLIC_KEY_X",
  "LOCAL_TEST_COMPLIANCE_SECRET_KEY",
  "COMPLIANCE_SECRET_KEY",
] as const;

// A local run that names no security council gets this hardhat account, which holds no other role.
const LOCAL_COUNCIL = "0x15d34AAf54267DB7D7c367839AAf71A00a2C6A65";

/** A run that names no compliance source deploys against the shared test ceremony. */
async function quietDeploy(env: Record<string, string>): Promise<{
  ok: boolean;
  output: string;
  ceremonyFile: string | null;
  record: LaunchRecord | null;
}> {
  if (COMPLIANCE_SOURCE_VARS.every((k) => (env[k] ?? "") === "")) {
    env = {
      ...env,
      COMPLIANCE_CEREMONY_FILE: (await sharedTestCeremony()).file,
    };
  }
  if (!("SECURITY_COUNCIL_SAFE" in env)) {
    env = { ...env, SECURITY_COUNCIL_SAFE: LOCAL_COUNCIL };
  }
  const lines: string[] = [];
  const realLog = console.log;
  console.log = (...args: unknown[]) => {
    lines.push(args.map(String).join(" "));
  };
  const deployDir = env.DEPLOYMENTS_DIR ?? DEPLOY_DIR;
  try {
    const result = await withEnvAsync(
      { ...env, DEPLOYMENTS_DIR: deployDir },
      () => deploy(),
    );
    if (path.dirname(result.deployFile) !== deployDir) {
      throw new Error(
        `deploy wrote its record to ${result.deployFile}, outside DEPLOYMENTS_DIR ${deployDir}`,
      );
    }
    return {
      ok: true,
      output: lines.join("\n"),
      ceremonyFile: result.ceremonyFile,
      record: result.deployment as unknown as LaunchRecord,
    };
  } catch (e) {
    const message = e instanceof Error ? e.message : String(e);
    return {
      ok: false,
      output: `${lines.join("\n")}\n${message}`,
      ceremonyFile: null,
      record: null,
    };
  } finally {
    console.log = realLog;
  }
}

describe("launch-shaped deployment on the in-process chain", function () {
  this.timeout(600000);

  // Its own directory, so the file assertions see this run's files only.
  const deployDir = fs.mkdtempSync(path.join(os.tmpdir(), "launch-shaped-"));
  let ceremony: Awaited<ReturnType<typeof writeTestCeremony>>;
  let run: Awaited<ReturnType<typeof quietDeploy>>;
  let record: LaunchRecord;
  let govSafe: string;
  let guardianSafe: string;
  let councilSafe: string;
  const govOwners = Array.from(
    { length: 5 },
    () => ethers.Wallet.createRandom().address,
  );
  const guardianOwners = Array.from(
    { length: 3 },
    () => ethers.Wallet.createRandom().address,
  );
  const councilOwners = Array.from(
    { length: 5 },
    () => ethers.Wallet.createRandom().address,
  );

  before(async function () {
    const usdcLike = await (
      await ethers.getContractFactory("MockERC20")
    ).deploy("USD Coin", "USDC", 6);
    const feeToken = await (
      await ethers.getContractFactory("MockERC20")
    ).deploy("Fee Coin", "FEE", 6);
    govSafe = await installSafe(govOwners, 3);
    guardianSafe = await installSafe(guardianOwners, 2);
    councilSafe = await installSafe(councilOwners, 3);
    ceremony = await writeTestCeremony(HARDHAT, 3, 4);
    run = await quietDeploy({
      ...NO_KEY_ENV,
      DEPLOYMENTS_DIR: deployDir,
      GOV_SAFE: govSafe,
      GUARDIAN_SAFE: guardianSafe,
      SECURITY_COUNCIL_SAFE: councilSafe,
      STAKING_TOKEN: await usdcLike.getAddress(),
      FEE_ASSETS: await feeToken.getAddress(),
      MIN_STAKE: "1000",
      MIN_STAKE_FLOOR: "250",
      MULTISIG_VERIFIERS: "stub",
      COMPLIANCE_CEREMONY_FILE: ceremony.file,
    });
    if (run.record !== null) record = run.record;
  });

  after(function () {
    fs.rmSync(deployDir, { recursive: true, force: true });
  });

  it("runs to completion", function () {
    expect(run.ok, run.output.slice(-2000)).to.equal(true);
  });

  it("binds the pool to the ceremony's key, keeps its transcript and writes no secret", async function () {
    expect(run.output).to.contain(
      "Using the compliance key from the verified DKG ceremony transcript; its shares stay with the participants",
    );
    expect(record.compliance.source).to.equal("ceremony");
    expect(record.compliance.ceremony?.transcriptSha256).to.equal(
      ceremony.run.digest,
    );
    expect(record.compliance.ceremony?.threshold).to.equal(3);
    expect(record.compliance.ceremony?.committeeSize).to.equal(4);
    expect(run.ceremonyFile).to.be.a("string");
    expect(path.dirname(run.ceremonyFile as string)).to.equal(deployDir);
    expect(fs.readFileSync(run.ceremonyFile as string, "utf8")).to.equal(
      ceremony.run.serialized,
    );
    expect(
      fs.readdirSync(deployDir).filter((f) => f.includes("secret")),
    ).to.deep.equal([]);
    const darkPool = await ethers.getContractAt(
      "DarkPool",
      record.contracts.darkPool,
    );
    const [x, y] = await darkPool.complianceKey();
    expect([x, y]).to.deep.equal([...ceremony.run.transcript.complianceKey]);
    const registry = await ethers.getContractAt(
      "ComplianceRegistry",
      record.contracts.complianceRegistry,
    );
    expect(await registry.threshold()).to.equal(3n);
    expect(await registry.committeeSize()).to.equal(4n);
  });

  it("writes the stake and its floor in the 6-decimal token's own units", async function () {
    const registry = await ethers.getContractAt(
      "NoxRegistry",
      record.contracts.noxRegistry,
    );
    expect(await registry.minStakeAmount()).to.equal(1000_000000n);
    expect(await registry.minStakeFloor()).to.equal(250_000000n);
    expect(record.staking).to.deep.equal({
      token: record.contracts.stakingToken,
      decimals: 6,
      minStake: "1000000000",
      minStakeFloor: "250000000",
    });
  });

  it("reads all three Safes' owners and records them when they are disjoint", function () {
    expect(run.output).to.contain(
      "Safe owners disjoint: Gov 3-of-5, Guardian 2-of-3, Security council 3-of-5",
    );
    expect(record.governance.safeOwners).to.deep.equal({
      GOV_SAFE: { owners: govOwners, threshold: 3 },
      GUARDIAN_SAFE: { owners: guardianOwners, threshold: 2 },
      SECURITY_COUNCIL_SAFE: { owners: councilOwners, threshold: 3 },
    });
    expect(record.governance.securityCouncilSafe).to.equal(councilSafe);
  });

  it("puts the reverting stub in the four multisig slots and real verifiers everywhere else", async function () {
    const darkPool = await ethers.getContractAt(
      "DarkPool",
      record.contracts.darkPool,
    );
    const stub = record.contracts.revertingVerifier;
    expect(stub).to.match(/^0x[0-9a-fA-F]{40}$/);
    expect(record.multisigVerifiers).to.equal("stub");
    const stubCodeHash = ethers.keccak256(await ethers.provider.getCode(stub));
    for (let circuitId = 0; circuitId < CIRCUIT_VERIFIERS.length; circuitId++) {
      const address = await darkPool.verifier(circuitId);
      const slot = record.verifierSlots[circuitId];
      expect(slot.address, `slot ${circuitId}`).to.equal(address);
      expect(slot.codeHash, `slot ${circuitId}`).to.equal(
        ethers.keccak256(await ethers.provider.getCode(address)),
      );
      if (MULTISIG_CIRCUIT_IDS.has(circuitId)) {
        expect(address, `slot ${circuitId}`).to.equal(stub);
        expect(slot.verifier).to.equal("RevertingVerifier");
        expect(slot.vkHash).to.equal(null);
      } else {
        expect(address, `slot ${circuitId}`).to.not.equal(stub);
        expect(slot.codeHash).to.not.equal(stubCodeHash);
        expect(slot.vkHash).to.match(/^0x[0-9a-fA-F]{64}$/);
      }
    }
    for (const name of [
      "WithdrawMultisigVerifier",
      "TransferMultisigVerifier",
      "SplitMultisigVerifier",
      "JoinMultisigVerifier",
    ]) {
      expect(record.vkHashes, name).to.not.have.property(name);
    }
    expect(run.output).to.contain(
      "[ok] Every circuit slot holds its intended verifier (multisig slots: stub)",
    );
  });

  it("wires the verifier registry: bound, sole self-administered slot writer, Timelock governor, council, live slots", async function () {
    const registryAddr = record.contracts.verifierRegistry;
    expect(registryAddr).to.match(/^0x[0-9a-fA-F]{40}$/);
    const registry = await ethers.getContractAt(
      "VerifierRegistry",
      registryAddr,
    );
    const darkPool = await ethers.getContractAt(
      "DarkPool",
      record.contracts.darkPool,
    );
    const role = ethers.id("VERIFIER_REGISTRY_ROLE");
    expect(await registry.pool()).to.equal(record.contracts.darkPool);
    expect(await darkPool.hasRole(role, registryAddr)).to.equal(true);
    expect(await darkPool.getRoleAdmin(role)).to.equal(role);
    expect(await darkPool.hasRole(role, record.governance.timelock)).to.equal(
      false,
    );
    expect(await registry.governor()).to.equal(record.governance.timelock);
    expect(await registry.securityCouncil()).to.equal(councilSafe);
    expect(
      await darkPool.hasRole(await darkPool.HARD_PAUSER_ROLE(), councilSafe),
    ).to.equal(true);
    expect(await registry.heldShutVerifier()).to.equal(
      record.contracts.revertingVerifier,
    );
    for (let circuitId = 0; circuitId < CIRCUIT_VERIFIERS.length; circuitId++) {
      const slot = record.verifierSlots[circuitId];
      const live = await registry.liveVerifier(circuitId);
      if (MULTISIG_CIRCUIT_IDS.has(circuitId)) {
        expect(live, `circuit ${circuitId}`).to.equal(ethers.ZeroAddress);
        continue;
      }
      expect(live, `circuit ${circuitId}`).to.equal(slot.address);
      expect((await registry.entry(live)).keyHash).to.equal(slot.vkHash);
    }
    for (const line of [
      "[ok] VerifierRegistry is bound to DarkPool and is the only, self-administered VERIFIER_REGISTRY holder",
      "[ok] VerifierRegistry records every live slot and holds the rest shut with the reverting stub",
    ]) {
      expect(run.output).to.contain(line);
    }
  });

  it("rejects a multisig spend at the stub with its own error", async function () {
    const darkPool = await ethers.getContractAt(
      "DarkPool",
      record.contracts.darkPool,
    );
    const stub = await ethers.getContractAt(
      "RevertingVerifier",
      record.contracts.revertingVerifier,
    );
    const [rootLog] = await ethers.provider.getLogs({
      address: record.contracts.darkPool,
      topics: [ethers.id("CheckpointSaved(bytes32,uint256)")],
      fromBlock: 0,
    });
    expect(await darkPool.isKnownRoot(rootLog.topics[1])).to.equal(true);
    const inputs: string[] = Array.from({ length: 17 }, () => ethers.ZeroHash);
    inputs[3] = ethers.toBeHex(ceremony.run.transcript.complianceKey[0], 32);
    inputs[4] = ethers.toBeHex(ceremony.run.transcript.complianceKey[1], 32);
    inputs[6] = rootLog.topics[1];
    await expect(
      darkPool.withdrawMultisig("0x", inputs),
    ).to.be.revertedWithCustomError(stub, "VerifierNotConfigured");
    await expect(stub.verify("0x", [])).to.be.revertedWithCustomError(
      stub,
      "VerifierNotConfigured",
    );
  });

  it("leaves the Kage module out by default", function () {
    expect(record.kage).to.equal(null);
    expect(record.contracts).to.not.have.property("kageRegistry");
    expect(run.output).to.contain("Kage module: off");
  });

  it("does not leave a secrets file behind for this run", function () {
    const deployFile = /Deployment record: (\S+)/.exec(run.output)?.[1];
    expect(deployFile, "record path").to.be.a("string");
    expect(path.dirname(deployFile as string)).to.equal(deployDir);
    expect(fs.existsSync(deployFile as string)).to.equal(true);
    expect(
      fs.readdirSync(deployDir).filter((f) => f.endsWith(".secrets.json")),
    ).to.deep.equal([]);
  });
});

describe("Kage module deployment on the in-process chain", function () {
  this.timeout(600000);

  const GOV = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8";
  const GUARDIAN = "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC";
  let run: Awaited<ReturnType<typeof quietDeploy>>;
  let record: LaunchRecord;
  let kage: NonNullable<LaunchRecord["kage"]>;
  let kageToken: string;
  let recordFile: string;
  let registrationOperation: string;

  async function throughTimelock(
    target: string,
    data: string,
  ): Promise<string> {
    const gov = await ethers.getSigner(GOV);
    const timelock = await ethers.getContractAt(
      "TimelockController",
      record.governance.timelock,
      gov,
    );
    const salt = ethers.hexlify(ethers.randomBytes(32));
    await (
      await timelock.schedule(target, 0, data, ethers.ZeroHash, salt, 0)
    ).wait();
    await (
      await timelock.execute(target, 0, data, ethers.ZeroHash, salt)
    ).wait();
    return timelock.hashOperation(target, 0, data, ethers.ZeroHash, salt);
  }

  /** Schedules without executing, as governance queues a call for review; returns the operation id. */
  async function scheduleOnly(
    calls: readonly { target: string; data: string }[],
  ): Promise<string> {
    const gov = await ethers.getSigner(GOV);
    const timelock = await ethers.getContractAt(
      "TimelockController",
      record.governance.timelock,
      gov,
    );
    const salt = ethers.hexlify(ethers.randomBytes(32));
    const targets = calls.map((c) => c.target);
    const values = calls.map(() => 0);
    const payloads = calls.map((c) => c.data);
    await (
      await timelock.scheduleBatch(
        targets,
        values,
        payloads,
        ethers.ZeroHash,
        salt,
        0,
      )
    ).wait();
    return timelock.hashOperationBatch(
      targets,
      values,
      payloads,
      ethers.ZeroHash,
      salt,
    );
  }

  async function scheduledCheckError(operationId: string): Promise<string> {
    const realLog = console.log;
    console.log = () => undefined;
    try {
      await checkScheduledKageRegistration(recordFile, operationId);
      return "";
    } catch (e) {
      return e instanceof Error ? e.message : String(e);
    } finally {
      console.log = realLog;
    }
  }

  function registration(
    overrides: Partial<{
      controller: string;
      verifier: string;
      maxPast: bigint;
    }>,
  ): string {
    const iface = new ethers.Interface([
      "function registerSettlementModule(address,address,uint8,uint8,uint8,uint32,uint32)",
    ]);
    return iface.encodeFunctionData("registerSettlementModule", [
      overrides.controller ?? kage.settlement,
      overrides.verifier ?? kage.verifier,
      2,
      4,
      0,
      overrides.maxPast ?? 0n,
      2n ** 32n - 1n,
    ]);
  }

  before(async function () {
    const token = await (
      await ethers.getContractFactory("MockERC20")
    ).deploy("USD Coin", "USDC", 6);
    kageToken = await token.getAddress();
    run = await quietDeploy({
      ...NO_KEY_ENV,
      GOV_SAFE: GOV,
      GUARDIAN_SAFE: GUARDIAN,
      STAKING_TOKEN: "",
      FEE_ASSETS: "",
      MIN_STAKE: "",
      MIN_STAKE_FLOOR: "",
      MULTISIG_VERIFIERS: "",
      TIMELOCK_MIN_DELAY_SECS: "0",
      ADMIN_TRANSFER_DELAY_SECS: "0",
      ALLOW_SHORT_GOVERNANCE_DELAY: "1",
      KAGE_MODULE: "on",
      KAGE_STAKING_TOKEN: kageToken,
      KAGE_MIN_STAKE: "10000",
      KAGE_MIN_STAKE_FLOOR: "1000",
      KAGE_EXIT_DELAY_SECS: "",
    });
    if (run.record !== null && run.record.kage !== null) {
      record = run.record;
      kage = run.record.kage;
    }
    recordFile = /Deployment record: (\S+)/.exec(run.output)?.[1] ?? "";
  });

  it("deploys the registry and settlement and wires them to the pool", async function () {
    expect(run.ok, run.output.slice(-2000)).to.equal(true);
    const settlement = await ethers.getContractAt(
      "KageSettlement",
      kage.settlement,
    );
    expect(await settlement.DARK_POOL()).to.equal(record.contracts.darkPool);
    expect(await settlement.REGISTRY()).to.equal(kage.registry);
    expect(record.contracts.kageRegistry).to.equal(kage.registry);
    expect(record.contracts.kageSettlement).to.equal(kage.settlement);
    expect(kage.verifier).to.equal(record.contracts.kageVerifier);
    expect(kage.settlementTypehash).to.equal(
      "0x7ffa2d5aad35edb790ebb58164e6295a1d3de164ece1e8683f412d87f1157fda",
    );
    expect(kage.eip712Domain).to.deep.equal({
      name: "HisokaKageSettlement",
      version: "1",
      chainId: 31337,
      verifyingContract: kage.settlement,
    });
  });

  it("stakes the 6-decimal token in its own units with a 7-day exit delay", async function () {
    const registry = await ethers.getContractAt("KageRegistry", kage.registry);
    expect(await registry.stakingToken()).to.equal(kageToken);
    expect(await registry.minStake()).to.equal(10000_000000n);
    expect(await registry.minStakeFloor()).to.equal(1000_000000n);
    expect(await registry.exitDelay()).to.equal(604800n);
    expect(kage.stakingTokenDecimals).to.equal(6);
  });

  it("hands every registry role to governance and pins it before and after the renounce", async function () {
    const registry = await ethers.getContractAt("KageRegistry", kage.registry);
    expect(await registry.defaultAdmin()).to.equal(record.governance.timelock);
    expect(
      await registry.hasRole(await registry.SLASHER_ROLE(), GUARDIAN),
    ).to.equal(true);
    for (const role of [
      await registry.CONFIG_ROLE(),
      await registry.UPGRADER_ROLE(),
    ]) {
      expect(await registry.hasRole(role, record.governance.timelock)).to.equal(
        true,
      );
    }
    expect(run.output).to.contain(
      "[ok] Every role on Timelock, DarkPool, NoxRegistry, NoxRewardPool, ComplianceRegistry and KageRegistry is still held",
    );
    expect(run.output).to.contain(
      "[ok] KageSettlement is linked to DarkPool and KageRegistry",
    );
  });

  it("leaves the module unregistered until the Timelock runs the recorded call", async function () {
    const darkPool = await ethers.getContractAt(
      "DarkPool",
      record.contracts.darkPool,
    );
    expect(
      await kageModuleProblems(darkPool, kage.settlement, kage.verifier),
    ).to.deep.equal([
      `no settlement module is registered for ${kage.settlement}`,
    ]);
    let error = "";
    try {
      await checkKageModule(recordFile);
    } catch (e) {
      error = e instanceof Error ? e.message : String(e);
    }
    expect(error).to.contain("no settlement module is registered");
  });

  it("passes the recorded registration call while it waits in the Timelock", async function () {
    const id = await scheduleOnly([
      {
        target: kage.moduleRegistration.target,
        data: kage.moduleRegistration.data,
      },
    ]);
    expect(await scheduledCheckError(id)).to.equal("");
    const darkPool = await ethers.getContractAt(
      "DarkPool",
      record.contracts.darkPool,
    );
    expect(
      await kageModuleProblems(darkPool, kage.settlement, kage.verifier),
    ).to.deep.equal([
      `no settlement module is registered for ${kage.settlement}`,
    ]);
  });

  it("finds the scheduled registration through a provider that caps log ranges, and names a search that starts after it", async function () {
    const id = await scheduleOnly([
      {
        target: kage.moduleRegistration.target,
        data: kage.moduleRegistration.data,
      },
    ]);
    const scheduledAt = await ethers.provider.getBlockNumber();
    await ethers.provider.send("evm_mine", []);
    const realLog = console.log;
    console.log = () => undefined;
    try {
      await withLogRangeCap(3, () =>
        checkScheduledKageRegistration(recordFile, id, {
          fromBlock: null,
          rangeBlocks: 3,
        }),
      );
      expect(
        await rejectionOf(
          withLogRangeCap(3, () =>
            checkScheduledKageRegistration(recordFile, id, {
              fromBlock: null,
              rangeBlocks: 10000,
            }),
          ),
        ),
      ).to.match(
        /eth_getLogs over blocks \d+\.\.\d+ failed \(10000 blocks per request; .*exceeds the 3-block cap/,
      );
      const latest = await ethers.provider.getBlockNumber();
      expect(
        await rejectionOf(
          checkScheduledKageRegistration(recordFile, id, {
            fromBlock: scheduledAt + 1,
            rangeBlocks: 3,
          }),
        ),
      ).to.contain(
        `is pending but blocks ${scheduledAt + 1}..${latest} hold no CallScheduled event for it; set ` +
          "KAGE_SCHEDULE_FROM_BLOCK at or below the block that scheduled it",
      );
      expect(
        await rejectionOf(
          checkScheduledKageRegistration(recordFile, id, {
            fromBlock: latest + 1000,
            rangeBlocks: 3,
          }),
        ),
      ).to.contain(
        `The search start block ${latest + 1000} (KAGE_SCHEDULE_FROM_BLOCK) is above the latest block ${latest}`,
      );
      const lateRecordFile = path.join(DEPLOY_DIR, "kage-late-start.json");
      const lateRecord = JSON.parse(fs.readFileSync(recordFile, "utf8")) as {
        meta: { startBlock: number };
      };
      lateRecord.meta.startBlock = latest + 1000;
      fs.writeFileSync(lateRecordFile, JSON.stringify(lateRecord));
      expect(
        await rejectionOf(
          checkScheduledKageRegistration(lateRecordFile, id, {
            fromBlock: null,
            rangeBlocks: 3,
          }),
        ),
      ).to.contain(
        `The search start block ${latest + 1000} (the record's startBlock in ${lateRecordFile}) is above the ` +
          `latest block ${latest}`,
      );
    } finally {
      console.log = realLog;
    }
  });

  it("refuses a scheduled registration with an unbounded past window, another verifier or another controller", async function () {
    const target = record.contracts.darkPool;
    const unbounded = await scheduleOnly([
      { target, data: registration({ maxPast: 2n ** 32n - 1n }) },
    ]);
    expect(await scheduledCheckError(unbounded)).to.contain(
      "maxPast is 4294967295, expected 0",
    );
    const otherVerifier = record.verifierSlots[0].address;
    const wrongVerifier = await scheduleOnly([
      { target, data: registration({ verifier: otherVerifier }) },
    ]);
    expect(await scheduledCheckError(wrongVerifier)).to.contain(
      `module verifier is ${otherVerifier}, expected ${kage.verifier}`,
    );
    const otherController = ethers.Wallet.createRandom().address;
    const wrongController = await scheduleOnly([
      { target, data: registration({ controller: otherController }) },
    ]);
    expect(await scheduledCheckError(wrongController)).to.contain(
      `controller is ${otherController}, expected ${kage.settlement}`,
    );
  });

  it("refuses an operation that batches the registration with another call", async function () {
    const target = record.contracts.darkPool;
    const darkPool = await ethers.getContractAt("DarkPool", target);
    const batched = await scheduleOnly([
      { target, data: kage.moduleRegistration.data },
      {
        target,
        data: darkPool.interface.encodeFunctionData("disableModule", [
          kage.settlement,
        ]),
      },
    ]);
    expect(await scheduledCheckError(batched)).to.contain(
      "operation holds 2 calls; the Kage registration must be scheduled as a single call",
    );
  });

  it("refuses an operation id the Timelock does not hold, and a malformed id", async function () {
    const unknown = ethers.hexlify(ethers.randomBytes(32));
    expect(await scheduledCheckError(unknown)).to.contain(
      `holds no pending operation ${unknown}`,
    );
    expect(await scheduledCheckError("0x1234")).to.contain(
      "must be a 0x-prefixed 32-byte Timelock operation id",
    );
  });

  it("checks the scheduled call's target, value, selector and encoding", function () {
    const darkPool = record.contracts.darkPool;
    const data = kage.moduleRegistration.data;
    const problems = (call: { target: string; value: bigint; data: string }) =>
      scheduledKageRegistrationProblems(
        [call],
        darkPool,
        kage.settlement,
        kage.verifier,
      );
    expect(problems({ target: darkPool, value: 0n, data })).to.deep.equal([]);
    expect(problems({ target: kage.registry, value: 0n, data })).to.deep.equal([
      `target is ${kage.registry}, expected DarkPool ${darkPool}`,
    ]);
    expect(problems({ target: darkPool, value: 1n, data })).to.deep.equal([
      "value is 1, expected 0",
    ]);
    expect(
      problems({
        target: darkPool,
        value: 0n,
        data: `0xdeadbeef${data.slice(10)}`,
      }),
    ).to.deep.equal([
      "calldata selector 0xdeadbeef is not registerSettlementModule",
    ]);
    expect(
      problems({ target: darkPool, value: 0n, data: `${data}00` }),
    ).to.deep.equal([
      "calldata decodes to the Kage registration but is not its canonical encoding",
    ]);
    expect(
      scheduledKageRegistrationProblems(
        [],
        darkPool,
        kage.settlement,
        kage.verifier,
      ),
    ).to.deep.equal([
      "operation holds 0 calls; the Kage registration must be scheduled as a single call",
    ]);
  });

  it("registers with maxPast 0 through the Timelock and passes the post-registration check", async function () {
    registrationOperation = await throughTimelock(
      kage.moduleRegistration.target,
      kage.moduleRegistration.data,
    );
    const darkPool = await ethers.getContractAt(
      "DarkPool",
      record.contracts.darkPool,
    );
    const m = await darkPool.settlementModule(kage.settlement);
    expect(m.maxPast).to.equal(0n);
    expect(m.maxFuture).to.equal(2n ** 32n - 1n);
    expect(
      await kageModuleProblems(darkPool, kage.settlement, kage.verifier),
    ).to.deep.equal([]);
    const realLog = console.log;
    console.log = () => undefined;
    try {
      await checkKageModule(recordFile);
    } finally {
      console.log = realLog;
    }
  });

  it("refuses the pre-execution check once the registration has executed", async function () {
    expect(await scheduledCheckError(registrationOperation)).to.contain(
      "has already executed; run without KAGE_OPERATION_ID",
    );
  });

  it("flags a Kage controller registered with the generic 300-second past window", async function () {
    const settlement = await (
      await ethers.getContractFactory("KageSettlement")
    ).deploy(record.contracts.darkPool, kage.registry);
    const controller = await settlement.getAddress();
    const iface = new ethers.Interface([
      "function registerSettlementModule(address,address,uint8,uint8,uint8,uint32,uint32)",
    ]);
    await throughTimelock(
      record.contracts.darkPool,
      iface.encodeFunctionData("registerSettlementModule", [
        controller,
        kage.verifier,
        2,
        4,
        0,
        300,
        2n ** 32n - 1n,
      ]),
    );
    const darkPool = await ethers.getContractAt(
      "DarkPool",
      record.contracts.darkPool,
    );
    expect(
      await kageModuleProblems(darkPool, controller, kage.verifier),
    ).to.deep.equal(["maxPast is 300, expected 0"]);
  });

  it("flags a Kage controller registered with a verifier other than the Kage verifier", async function () {
    const settlement = await (
      await ethers.getContractFactory("KageSettlement")
    ).deploy(record.contracts.darkPool, kage.registry);
    const controller = await settlement.getAddress();
    const otherVerifier = record.verifierSlots[0].address;
    expect(otherVerifier).to.not.equal(kage.verifier);
    const iface = new ethers.Interface([
      "function registerSettlementModule(address,address,uint8,uint8,uint8,uint32,uint32)",
    ]);
    await throughTimelock(
      record.contracts.darkPool,
      iface.encodeFunctionData("registerSettlementModule", [
        controller,
        otherVerifier,
        2,
        4,
        0,
        0,
        2n ** 32n - 1n,
      ]),
    );
    const darkPool = await ethers.getContractAt(
      "DarkPool",
      record.contracts.darkPool,
    );
    expect(
      await kageModuleProblems(darkPool, controller, kage.verifier),
    ).to.deep.equal([
      `module verifier is ${otherVerifier}, expected ${kage.verifier}`,
    ]);
  });

  it("flags the registered Kage module once the pauser disables it", async function () {
    const darkPool = await ethers.getContractAt(
      "DarkPool",
      record.contracts.darkPool,
      await ethers.getSigner(GUARDIAN),
    );
    await (await darkPool.disableModule(kage.settlement)).wait();
    try {
      expect(
        await kageModuleProblems(darkPool, kage.settlement, kage.verifier),
      ).to.deep.equal(["module is not active"]);
      let error = "";
      try {
        await checkKageModule(recordFile);
      } catch (e) {
        error = e instanceof Error ? e.message : String(e);
      }
      expect(error).to.contain("module is not active");
    } finally {
      await throughTimelock(
        record.contracts.darkPool,
        darkPool.interface.encodeFunctionData("enableModule", [
          kage.settlement,
        ]),
      );
    }
  });
});

describe("archive-deployment.sh", function () {
  this.timeout(600000);

  const root = path.join(__dirname, "../..");
  const deployments = DEPLOY_DIR;
  let name: string;

  function archive(
    deploymentName: string,
    env: Record<string, string> = {},
    script: string = path.join(root, "scripts/archive-deployment.sh"),
  ): {
    status: number | null;
    output: string;
  } {
    const r = spawnSync("bash", [script, deploymentName], {
      cwd: root,
      encoding: "utf8",
      env: { ...process.env, DEPLOYMENTS_DIR: deployments, ...env },
    });
    return { status: r.status, output: `${r.stdout}${r.stderr}` };
  }

  before(async function () {
    const r = await quietDeploy({
      ...NO_KEY_ENV,
      GOV_SAFE: "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
      GUARDIAN_SAFE: "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC",
      STAKING_TOKEN: "",
      FEE_ASSETS: "",
      MIN_STAKE: "",
      MIN_STAKE_FLOOR: "",
      MULTISIG_VERIFIERS: "stub",
    });
    expect(r.ok, r.output.slice(-2000)).to.equal(true);
    expect(r.output).to.contain(
      "multisig actions and multisig Nox fees revert until the Timelock activates the real verifiers",
    );
    const deployFile = /Deployment record: (\S+)/.exec(r.output)?.[1] ?? "";
    name = path.basename(deployFile, ".json");
  });

  it("archives the stub verifier, the hook interface and both payment adapters' identity", function () {
    const r = archive(name);
    expect(r.status, r.output).to.equal(0);
    expect(r.output).to.contain(
      "Circuit artifacts and verifier VK hashes match the record",
    );
    expect(r.output).to.contain(
      "Verifier runtime code hashes match the record",
    );
    const dir = path.join(deployments, "archives", name);
    expect(
      fs.existsSync(path.join(dir, "verifiers/RevertingVerifier.sol")),
    ).to.equal(true);
    for (const abi of [
      "IDarkPoolSettlement",
      "IProofVerifier",
      "RevertingVerifier",
    ]) {
      expect(fs.existsSync(path.join(dir, `abis/${abi}.json`)), abi).to.equal(
        true,
      );
    }
    const record = JSON.parse(
      fs.readFileSync(path.join(deployments, `${name}.json`), "utf8"),
    ) as LaunchRecord & {
      contractCodeHashes: Record<string, string>;
      constructorArgs: Record<string, unknown[]>;
    };
    const identity = JSON.parse(
      fs.readFileSync(path.join(dir, "identity.json"), "utf8"),
    ) as {
      settlementHook: { contract: string };
      multisigVerifiers: string;
      verifierSlots: LaunchRecord["verifierSlots"];
      paymentAdapters: Record<
        string,
        { address: string; codeHash: string; constructorArgs: unknown[] }
      >;
    };
    const archivedRuntimeHash = (verifier: string): string =>
      ethers.keccak256(
        (
          JSON.parse(
            fs.readFileSync(
              path.join(dir, `verifiers/${verifier}.json`),
              "utf8",
            ),
          ) as { deployedBytecode: string }
        ).deployedBytecode,
      );
    for (const slot of record.verifierSlots) {
      expect(
        archivedRuntimeHash(slot.verifier),
        `slot ${slot.circuitId}`,
      ).to.equal(slot.codeHash);
    }
    expect(archivedRuntimeHash("KageVerifier")).to.equal(
      record.contractCodeHashes.kageVerifier,
    );
    expect(identity.settlementHook.contract).to.equal(
      record.contracts.darkPool,
    );
    expect(identity.multisigVerifiers).to.equal("stub");
    expect(identity.verifierSlots).to.deep.equal(record.verifierSlots);
    expect(identity.paymentAdapters).to.deep.equal({
      standard: {
        address: record.contracts.howlPaymentAdapter,
        codeHash: record.contractCodeHashes.howlPaymentAdapter,
        constructorArgs: record.constructorArgs.howlPaymentAdapter,
      },
      multisig: {
        address: record.contracts.howlMultisigPaymentAdapter,
        codeHash: record.contractCodeHashes.howlMultisigPaymentAdapter,
        constructorArgs: record.constructorArgs.howlMultisigPaymentAdapter,
      },
    });
  });

  it("archives the libraries the DarkPool implementation links, and refuses a record that omits one", function () {
    const source = JSON.parse(
      fs.readFileSync(path.join(deployments, `${name}.json`), "utf8"),
    ) as LaunchRecord & { contractCodeHashes: Record<string, string> };
    const copy = `${name}-libraries`;
    fs.writeFileSync(
      path.join(deployments, `${copy}.json`),
      JSON.stringify(source),
    );
    const archived = archive(copy);
    expect(archived.status, archived.output).to.equal(0);
    const identity = JSON.parse(
      fs.readFileSync(
        path.join(deployments, "archives", copy, "identity.json"),
        "utf8",
      ),
    ) as { darkPoolLibraries: Record<string, unknown> };
    const entry = (key: string) => ({
      address: source.contracts[key],
      codeHash: source.contractCodeHashes[key],
    });
    expect(identity.darkPoolLibraries).to.deep.equal({
      Poseidon2: entry("poseidon2"),
      DarkPoolAdmin: entry("darkPoolAdmin"),
      PublicMemoLib: entry("publicMemoLib"),
    });

    const record = JSON.parse(JSON.stringify(source)) as typeof source;
    delete record.contracts.darkPoolAdmin;
    const broken = `${name}-no-admin-library`;
    fs.writeFileSync(
      path.join(deployments, `${broken}.json`),
      JSON.stringify(record),
    );
    const r = archive(broken);
    expect(r.status).to.equal(1);
    expect(r.output).to.contain(
      "contracts.darkPoolAdmin lacks an address or code hash",
    );
    expect(fs.existsSync(path.join(deployments, "archives", broken))).to.equal(
      false,
    );
  });

  it("refuses a record whose circuit or verifier hashes are not the working tree's build", function () {
    const source = JSON.parse(
      fs.readFileSync(path.join(deployments, `${name}.json`), "utf8"),
    ) as {
      multisigVerifiers: string;
      circuitHashes: Record<string, string>;
      vkHashes: Record<string, string>;
    };
    // A stub deploy never deployed the multisig verifiers, so the record has no VK hash for them to match.
    expect(source.multisigVerifiers).to.equal("stub");
    expect(source.vkHashes).to.not.have.property("WithdrawMultisigVerifier");
    const actualDeposit = source.circuitHashes.deposit;
    const otherHash = (hash: string): string =>
      hash.replace(/.$/, (c) => (c === "0" ? "1" : "0"));
    const cases: [string, (r: typeof source) => void, string][] = [
      [
        "circuit",
        (r) => {
          r.circuitHashes.deposit = otherHash(actualDeposit);
        },
        `deposit.json sha256 ${actualDeposit}, record circuitHashes.deposit ${otherHash(actualDeposit)}`,
      ],
      [
        "vk",
        (r) => {
          r.vkHashes.TransferVerifier = otherHash(r.vkHashes.TransferVerifier);
        },
        `TransferVerifier.sol VK_HASH ${source.vkHashes.TransferVerifier}, record vkHashes.TransferVerifier ${otherHash(source.vkHashes.TransferVerifier)}`,
      ],
      [
        "missing-vk",
        (r) => {
          delete r.vkHashes.KageVerifier;
        },
        `KageVerifier.sol VK_HASH ${source.vkHashes.KageVerifier}, record vkHashes.KageVerifier missing`,
      ],
      [
        "missing-circuit",
        (r) => {
          r.circuitHashes.swap_settle = "NOT_FOUND";
        },
        "record circuitHashes.swap_settle NOT_FOUND",
      ],
    ];
    for (const [label, tamper, message] of cases) {
      const record = JSON.parse(JSON.stringify(source)) as typeof source;
      tamper(record);
      const broken = `${name}-${label}`;
      const brokenFile = path.join(deployments, `${broken}.json`);
      fs.writeFileSync(brokenFile, JSON.stringify(record));
      const r = archive(broken);
      expect(r.status, label).to.equal(1);
      expect(r.output, label).to.contain("is not the build");
      expect(r.output, label).to.contain(message);
      expect(
        fs.existsSync(path.join(deployments, "archives", broken)),
        label,
      ).to.equal(false);
    }
  });

  it("refuses a record whose deployed verifier code is not the compiled verifier", function () {
    const source = JSON.parse(
      fs.readFileSync(path.join(deployments, `${name}.json`), "utf8"),
    ) as {
      verifierSlots: LaunchRecord["verifierSlots"];
      contractCodeHashes: Record<string, string>;
    };
    const otherHash = (hash: string): string =>
      hash.replace(/.$/, (c) => (c === "0" ? "1" : "0"));
    const transfer = source.verifierSlots[2];
    const stub = source.verifierSlots[6];
    const kage = source.contractCodeHashes.kageVerifier;
    expect([transfer.verifier, stub.verifier]).to.deep.equal([
      "TransferVerifier",
      "RevertingVerifier",
    ]);
    const cases: [string, (r: typeof source) => void, string][] = [
      [
        "slot-code",
        (r) => {
          r.verifierSlots[2].codeHash = otherHash(transfer.codeHash);
        },
        `TransferVerifier runtime code keccak256 ${transfer.codeHash}, record verifierSlots[2] ${otherHash(transfer.codeHash)}`,
      ],
      [
        "stub-code",
        (r) => {
          r.verifierSlots[6].codeHash = otherHash(stub.codeHash);
        },
        `RevertingVerifier runtime code keccak256 ${stub.codeHash}, record verifierSlots[6] ${otherHash(stub.codeHash)}`,
      ],
      [
        "kage-code",
        (r) => {
          r.contractCodeHashes.kageVerifier = otherHash(kage);
        },
        `KageVerifier runtime code keccak256 ${kage}, record contractCodeHashes.kageVerifier ${otherHash(kage)}`,
      ],
      [
        "unknown-verifier",
        (r) => {
          r.verifierSlots[0].verifier = "../DepositVerifier";
        },
        "verifierSlots[0] names ../DepositVerifier, which is not a verifier this archive knows",
      ],
      [
        "spaced-verifier",
        (r) => {
          r.verifierSlots[2].verifier = `TransferVerifier ${transfer.codeHash}`;
          r.verifierSlots[2].codeHash = source.verifierSlots[0].codeHash;
        },
        `verifierSlots[2] names TransferVerifier ${transfer.codeHash}, which is not a verifier this archive knows`,
      ],
    ];
    for (const [label, tamper, message] of cases) {
      const record = JSON.parse(JSON.stringify(source)) as typeof source;
      tamper(record);
      const broken = `${name}-${label}`;
      fs.writeFileSync(
        path.join(deployments, `${broken}.json`),
        JSON.stringify(record),
      );
      const r = archive(broken);
      expect(r.status, label).to.equal(1);
      expect(r.output, label).to.contain(
        "the compiled verifiers are not the code",
      );
      expect(r.output, label).to.contain(message);
      expect(
        fs.existsSync(path.join(deployments, "archives", broken)),
        label,
      ).to.equal(false);
    }
  });

  it("refuses before archiving anything when a compiled verifier artifact is missing", function () {
    const tree = fs.realpathSync(
      fs.mkdtempSync(path.join(os.tmpdir(), "archive-tree-")),
    );
    try {
      // The package as the script sees it, with every input linked from the real one except one compiled verifier.
      const pkg = path.join(tree, "evm-contracts");
      fs.mkdirSync(path.join(pkg, "scripts"), { recursive: true });
      const script = path.join(pkg, "scripts/archive-deployment.sh");
      fs.copyFileSync(path.join(root, "scripts/archive-deployment.sh"), script);
      fs.symlinkSync(
        path.join(root, "../circuits"),
        path.join(tree, "circuits"),
      );
      fs.symlinkSync(path.join(root, "contracts"), path.join(pkg, "contracts"));
      fs.symlinkSync(
        path.join(root, "node_modules"),
        path.join(pkg, "node_modules"),
      );
      const compiled = path.join(pkg, "artifacts/contracts");
      fs.mkdirSync(path.join(compiled, "verifiers"), { recursive: true });
      fs.symlinkSync(
        path.join(root, "artifacts/contracts/verifiers-stub"),
        path.join(compiled, "verifiers-stub"),
      );
      const realVerifiers = path.join(root, "artifacts/contracts/verifiers");
      for (const entry of fs.readdirSync(realVerifiers)) {
        if (entry === "JoinVerifier.sol") continue;
        fs.symlinkSync(
          path.join(realVerifiers, entry),
          path.join(compiled, "verifiers", entry),
        );
      }
      const copy = `${name}-no-compiled-join`;
      fs.copyFileSync(
        path.join(deployments, `${name}.json`),
        path.join(deployments, `${copy}.json`),
      );
      const r = archive(copy, {}, script);
      expect(r.status, r.output).to.equal(1);
      expect(r.output).to.contain(
        `compiled verifier not found: ${path.join(compiled, "verifiers/JoinVerifier.sol/HonkVerifier.json")}; ` +
          "run hardhat compile first",
      );
      expect(fs.existsSync(path.join(deployments, "archives", copy))).to.equal(
        false,
      );
    } finally {
      fs.rmSync(tree, { recursive: true, force: true });
    }
  });

  it("refuses, and leaves no archive, when an archived compiled verifier is not the code it checked", function () {
    const source = JSON.parse(
      fs.readFileSync(path.join(deployments, `${name}.json`), "utf8"),
    ) as { verifierSlots: LaunchRecord["verifierSlots"] };
    const transfer = source.verifierSlots[2];
    expect(transfer.verifier).to.equal("TransferVerifier");
    const shim = fs.mkdtempSync(path.join(os.tmpdir(), "archive-cp-"));
    try {
      // A cp that swaps the archived TransferVerifier artifact after copying it, as a change mid-run would.
      const realCp = spawnSync("bash", ["-c", "command -v cp"], {
        encoding: "utf8",
      }).stdout.trim();
      fs.writeFileSync(
        path.join(shim, "cp"),
        [
          "#!/usr/bin/env bash",
          `"${realCp}" "$@" || exit`,
          'dest="${@: -1}"',
          'case "${dest}" in */verifiers/TransferVerifier.json) printf \'{"deployedBytecode":"0x00"}\' > "${dest}" ;; esac',
          "",
        ].join("\n"),
        { mode: 0o755 },
      );
      const copy = `${name}-swapped-copy`;
      fs.copyFileSync(
        path.join(deployments, `${name}.json`),
        path.join(deployments, `${copy}.json`),
      );
      const r = archive(copy, { PATH: `${shim}:${process.env.PATH ?? ""}` });
      expect(r.status, r.output).to.equal(1);
      expect(r.output).to.contain("archived copies differ from the build");
      expect(r.output).to.contain(
        `TransferVerifier runtime code keccak256 ${ethers.keccak256("0x00")}, record verifierSlots[2] ` +
          transfer.codeHash,
      );
      expect(fs.existsSync(path.join(deployments, "archives", copy))).to.equal(
        false,
      );
    } finally {
      fs.rmSync(shim, { recursive: true, force: true });
    }
  });

  it("refuses a record whose verifier slot entry or verifier name is not plain data", function () {
    const source = JSON.parse(
      fs.readFileSync(path.join(deployments, `${name}.json`), "utf8"),
    ) as { verifierSlots: unknown[] };
    const cases: [string, (r: typeof source) => void, string][] = [
      [
        "slot-number",
        (r) => {
          r.verifierSlots[0] = 5;
        },
        "Cannot index number",
      ],
      [
        "verifier-object",
        (r) => {
          (r.verifierSlots[1] as { verifier: unknown }).verifier = {
            name: "WithdrawVerifier",
          };
        },
        "cannot read the deployed verifier code hashes",
      ],
      [
        "verifier-empty",
        (r) => {
          (r.verifierSlots[3] as { verifier: unknown }).verifier = "";
        },
        "verifierSlots[3] names missing, which is not a verifier this archive knows",
      ],
    ];
    for (const [label, tamper, message] of cases) {
      const record = JSON.parse(JSON.stringify(source)) as typeof source;
      tamper(record);
      const broken = `${name}-${label}`;
      fs.writeFileSync(
        path.join(deployments, `${broken}.json`),
        JSON.stringify(record),
      );
      const r = archive(broken);
      expect(r.status, label).to.not.equal(0);
      expect(r.output, label).to.contain(message);
      expect(
        fs.existsSync(path.join(deployments, "archives", broken)),
        label,
      ).to.equal(false);
    }
  });

  it("refuses a record that lacks the multisig adapter or the verifier identity", function () {
    const record = JSON.parse(
      fs.readFileSync(path.join(deployments, `${name}.json`), "utf8"),
    ) as Record<string, Record<string, unknown>>;
    delete record.contracts.howlMultisigPaymentAdapter;
    delete record.constructorArgs.howlMultisigPaymentAdapter;
    delete record.verifierSlots;
    const broken = `${name}-incomplete`;
    const brokenFile = path.join(deployments, `${broken}.json`);
    fs.writeFileSync(brokenFile, JSON.stringify(record));
    const r = archive(broken);
    expect(r.status).to.equal(1);
    expect(r.output).to.contain("contracts.howlMultisigPaymentAdapter missing");
    expect(r.output).to.contain(
      "constructorArgs.howlMultisigPaymentAdapter missing",
    );
    expect(r.output).to.contain("verifierSlots must list 10 circuit slots");
    expect(fs.existsSync(path.join(deployments, "archives", broken))).to.equal(
      false,
    );
  });

  it("archives a Kage deployment's module and refuses one whose layout is not maxPast 0", async function () {
    const r = await quietDeploy({
      ...NO_KEY_ENV,
      GOV_SAFE: "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
      GUARDIAN_SAFE: "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC",
      STAKING_TOKEN: "",
      FEE_ASSETS: "",
      MIN_STAKE: "",
      MIN_STAKE_FLOOR: "",
      MULTISIG_VERIFIERS: "",
      KAGE_MODULE: "on",
      KAGE_STAKING_TOKEN: "",
      KAGE_MIN_STAKE: "",
      KAGE_MIN_STAKE_FLOOR: "",
    });
    expect(r.ok, r.output.slice(-2000)).to.equal(true);
    const kageName = path.basename(
      /Deployment record: (\S+)/.exec(r.output)?.[1] ?? "",
      ".json",
    );
    const ok = archive(kageName);
    expect(ok.status, ok.output).to.equal(0);
    const dir = path.join(deployments, "archives", kageName);
    for (const abi of ["KageRegistry", "KageSettlement", "IKageRegistry"]) {
      expect(fs.existsSync(path.join(dir, `abis/${abi}.json`)), abi).to.equal(
        true,
      );
    }
    const kageRecord = r.record?.kage;
    const identity = JSON.parse(
      fs.readFileSync(path.join(dir, "identity.json"), "utf8"),
    ) as {
      settlementHook: {
        modules: { controller: string; layout: Record<string, number> }[];
      };
      kage: LaunchRecord["kage"];
    };
    expect(identity.kage).to.deep.equal(kageRecord);
    expect(identity.settlementHook.modules).to.have.length(1);
    expect(identity.settlementHook.modules[0].controller).to.equal(
      kageRecord?.settlement,
    );
    expect(identity.settlementHook.modules[0].layout.maxPast).to.equal(0);

    const tampered = JSON.parse(
      fs.readFileSync(path.join(deployments, `${kageName}.json`), "utf8"),
    ) as { kage: { moduleLayout: { maxPast: number } } };
    tampered.kage.moduleLayout.maxPast = 300;
    const broken = `${kageName}-maxpast`;
    const brokenFile = path.join(deployments, `${broken}.json`);
    fs.writeFileSync(brokenFile, JSON.stringify(tampered));
    const refused = archive(broken);
    expect(refused.status).to.equal(1);
    expect(refused.output).to.contain(
      "kage section lacks its contracts, its registration call, or maxPast 0",
    );
  });
});

describe("Safe ownership checks on the in-process chain", function () {
  this.timeout(600000);

  it("warns, without refusing, when the Safes share an owner on a test chain", async function () {
    const shared = ethers.Wallet.createRandom().address;
    const govSafe = ethers.Wallet.createRandom().address;
    const guardianSafe = ethers.Wallet.createRandom().address;
    const others = Array.from(
      { length: 6 },
      () => ethers.Wallet.createRandom().address,
    );
    await ethers.provider.send("hardhat_setCode", [
      govSafe,
      safeCode([shared, ...others.slice(0, 4)], 3),
    ]);
    await ethers.provider.send("hardhat_setCode", [
      guardianSafe,
      safeCode([shared, ...others.slice(4)], 2),
    ]);
    const r = await quietDeploy({
      ...NO_KEY_ENV,
      GOV_SAFE: govSafe,
      GUARDIAN_SAFE: guardianSafe,
      STAKING_TOKEN: "",
      FEE_ASSETS: "",
      MIN_STAKE: "",
      MIN_STAKE_FLOOR: "",
      MULTISIG_VERIFIERS: "",
    });
    expect(r.ok, r.output.slice(-2000)).to.equal(true);
    expect(r.output).to.contain(
      `WARNING: GUARDIAN_SAFE shares owner(s) ${shared} with GOV_SAFE; accepted only on test chain 31337.`,
    );
  });

  it("warns, without refusing, when the council shares an owner with the Gov Safe on a test chain", async function () {
    const shared = ethers.Wallet.createRandom().address;
    const owners = Array.from(
      { length: 9 },
      () => ethers.Wallet.createRandom().address,
    );
    const govSafe = ethers.Wallet.createRandom().address;
    const guardianSafe = ethers.Wallet.createRandom().address;
    const councilSafe = ethers.Wallet.createRandom().address;
    await ethers.provider.send("hardhat_setCode", [
      govSafe,
      safeCode([shared, ...owners.slice(0, 4)], 3),
    ]);
    await ethers.provider.send("hardhat_setCode", [
      guardianSafe,
      safeCode(owners.slice(4, 7), 2),
    ]);
    await ethers.provider.send("hardhat_setCode", [
      councilSafe,
      safeCode([shared, ...owners.slice(7)], 3),
    ]);
    const r = await quietDeploy({
      ...NO_KEY_ENV,
      GOV_SAFE: govSafe,
      GUARDIAN_SAFE: guardianSafe,
      SECURITY_COUNCIL_SAFE: councilSafe,
      STAKING_TOKEN: "",
      FEE_ASSETS: "",
      MIN_STAKE: "",
      MIN_STAKE_FLOOR: "",
      MULTISIG_VERIFIERS: "",
    });
    expect(r.ok, r.output.slice(-2000)).to.equal(true);
    expect(r.output).to.contain(
      `WARNING: SECURITY_COUNCIL_SAFE shares owner(s) ${shared} with GOV_SAFE; accepted only on test chain 31337.`,
    );
    expect(r.output).to.not.contain("Safe owners disjoint:");
  });

  it("refuses, before any transaction, a Safe address whose code does not answer as a Safe", async function () {
    const [deployer] = await ethers.getSigners();
    const notASafe = ethers.Wallet.createRandom().address;
    const govSafe = ethers.Wallet.createRandom().address;
    await ethers.provider.send("hardhat_setCode", [
      notASafe,
      fixedResponseCode(new Map()),
    ]);
    await ethers.provider.send("hardhat_setCode", [
      govSafe,
      safeCode([ethers.Wallet.createRandom().address], 1),
    ]);
    const nonceBefore = await ethers.provider.getTransactionCount(
      deployer.address,
    );
    const r = await quietDeploy({
      ...NO_KEY_ENV,
      GOV_SAFE: govSafe,
      GUARDIAN_SAFE: notASafe,
    });
    expect(r.ok).to.equal(false);
    expect(r.output).to.contain(
      `GUARDIAN_SAFE ${notASafe} does not answer as a Safe (getOwners/getThreshold/getModulesPaginated)`,
    );
    expect(r.output).to.not.contain("Step 1: Poseidon2");
    expect(
      await ethers.provider.getTransactionCount(deployer.address),
    ).to.equal(nonceBefore);
  });
});

describe("Safe controls and forced launch rules on the in-process chain", function () {
  this.timeout(600000);

  const pk = mulPointEscalar(Base8, 24681357n);
  let usdcLike: string;
  let ceremonyFile: string;
  let otherChainCeremonyFile: string;
  let feeToken: string;

  /** Code that answers the Safe getters directly, with an official singleton written into its slot 0. */
  async function installGetterCode(
    owners: readonly string[],
    threshold: number,
  ): Promise<string> {
    const address = ethers.Wallet.createRandom().address;
    await ethers.provider.send("hardhat_setCode", [
      address,
      safeCode(owners, threshold),
    ]);
    await setStorageWord(address, 0n, SAFE_V141_L2_SINGLETON);
    return address;
  }

  before(async function () {
    ceremonyFile = (await writeTestCeremony(HARDHAT)).file;
    otherChainCeremonyFile = (await writeTestCeremony(ETHEREUM)).file;
  });

  before(async function () {
    const factory = await ethers.getContractFactory("MockERC20");
    usdcLike = await (await factory.deploy("USD Coin", "USDC", 6)).getAddress();
    feeToken = await (await factory.deploy("Fee Coin", "FEE", 6)).getAddress();
  });

  it("deploys each pinned proxy runtime from its factory's creation code, pointing at its singleton", async function () {
    const masterCopy = new ethers.Interface([
      "function masterCopy() view returns (address)",
    ]);
    for (const [creationCode, singleton, label] of [
      [SAFE_V130_PROXY_CREATION, SAFE_V130_SINGLETON, "v1.3.0 GnosisSafeProxy"],
      [SAFE_V141_PROXY_CREATION, SAFE_V141_L2_SINGLETON, "v1.4.1 SafeProxy"],
    ]) {
      const proxy = await deployProxy(creationCode, singleton);
      const codeHash = ethers.keccak256(await ethers.provider.getCode(proxy));
      expect(SAFE_PROXY_CODE_HASHES.get(codeHash), label).to.equal(label);
      expect(await ethers.provider.getStorage(proxy, 0)).to.equal(
        ethers.zeroPadValue(singleton, 32),
      );
      const answer = await ethers.provider.call({
        to: proxy,
        data: masterCopy.encodeFunctionData("masterCopy"),
      });
      expect(
        masterCopy.decodeFunctionResult("masterCopy", answer)[0],
        label,
      ).to.equal(singleton);
    }
  });

  it("refuses a contract that answers owners and threshold but cannot list its modules", async function () {
    const iface = new ethers.Interface([
      "function getOwners() view returns (address[])",
      "function getThreshold() view returns (uint256)",
    ]);
    const coder = ethers.AbiCoder.defaultAbiCoder();
    const noModulesView = ethers.Wallet.createRandom().address;
    await ethers.provider.send("hardhat_setCode", [
      noModulesView,
      fixedResponseCode(
        new Map([
          [
            iface.getFunction("getOwners")?.selector ?? "",
            coder.encode(["address[]"], [randomOwners(3)]),
          ],
          [
            iface.getFunction("getThreshold")?.selector ?? "",
            coder.encode(["uint256"], [2]),
          ],
        ]),
      ),
    ]);
    const r = await quietDeploy({
      ...NO_KEY_ENV,
      FORCE_LAUNCH_RULES: "",
      GOV_SAFE: await installSafe(randomOwners(5), 3),
      GUARDIAN_SAFE: noModulesView,
    });
    expect(r.ok).to.equal(false);
    expect(r.output).to.contain(
      `GUARDIAN_SAFE ${noModulesView} does not answer as a Safe (getOwners/getThreshold/getModulesPaginated)`,
    );
    expect(r.output).to.not.contain("Step 1: Poseidon2");
  });

  it("warns, without refusing, about a 1-of-N Safe with a module and a guard on a test chain", async function () {
    const moduleAddr = ethers.Wallet.createRandom().address;
    const guardAddr = ethers.Wallet.createRandom().address;
    const govSafe = await installSafe(randomOwners(5), 3);
    const guardianSafe = await installSafe(
      randomOwners(3),
      1,
      [moduleAddr],
      guardAddr,
    );
    const r = await quietDeploy({
      ...NO_KEY_ENV,
      FORCE_LAUNCH_RULES: "",
      GOV_SAFE: govSafe,
      GUARDIAN_SAFE: guardianSafe,
      STAKING_TOKEN: "",
      FEE_ASSETS: "",
      MIN_STAKE: "",
      MIN_STAKE_FLOOR: "",
      MULTISIG_VERIFIERS: "",
    });
    expect(r.ok, r.output.slice(-2000)).to.equal(true);
    expect(r.output).to.contain(
      `WARNING: GUARDIAN_SAFE ${guardianSafe} threshold 1-of-3 is below 2; module(s) enabled: ${moduleAddr}; ` +
        `guard ${guardAddr.toLowerCase()} is set; accepted only on test chain 31337.`,
    );
    expect(r.output).to.not.contain(`WARNING: GOV_SAFE ${govSafe}`);
  });

  it("refuses every launch-chain rule on chain 31337 under FORCE_LAUNCH_RULES=1, before any transaction", async function () {
    const [deployer] = await ethers.getSigners();
    const govOwners = randomOwners(5);
    const guardianOwners = randomOwners(3);
    const gov = await installSafe(govOwners, 3);
    const guardian = await installSafe(guardianOwners, 2);
    const council = await installSafe(randomOwners(5), 3);
    const base: Record<string, string> = {
      ...NO_KEY_ENV,
      FORCE_LAUNCH_RULES: "1",
      GOV_SAFE: gov,
      GUARDIAN_SAFE: guardian,
      SECURITY_COUNCIL_SAFE: council,
      STAKING_TOKEN: usdcLike,
      FEE_ASSETS: feeToken,
      MIN_STAKE: "1000",
      MIN_STAKE_FLOOR: "250",
      MULTISIG_VERIFIERS: "stub",
      KAGE_MODULE: "",
      TIMELOCK_MIN_DELAY_SECS: "",
      ADMIN_TRANSFER_DELAY_SECS: "",
      COMPLIANCE_CEREMONY_FILE: ceremonyFile,
    };
    const moduleAddr = ethers.Wallet.createRandom().address;
    const guardAddr = ethers.Wallet.createRandom().address;
    const eoa = ethers.Wallet.createRandom().address;
    const imposterSingleton = ethers.Wallet.createRandom().address;
    const imposterProxy = await installSafe(
      guardianOwners,
      2,
      [],
      null,
      imposterSingleton,
    );
    const getterCode = await installGetterCode(guardianOwners, 2);
    const cases: [string, Record<string, string>, string][] = [
      [
        "short governance delay",
        { TIMELOCK_MIN_DELAY_SECS: "60" },
        "TIMELOCK_MIN_DELAY_SECS=60 is below the 604800s stage-0 exit window",
      ],
      [
        "missing fee asset",
        { FEE_ASSETS: "" },
        "FEE_ASSETS is required on network hardhat",
      ],
      [
        "compliance secret",
        { COMPLIANCE_CEREMONY_FILE: "", COMPLIANCE_SECRET_KEY: "7" },
        "COMPLIANCE_SECRET_KEY is not read",
      ],
      [
        "bare compliance public key",
        {
          COMPLIANCE_CEREMONY_FILE: "",
          COMPLIANCE_PUBLIC_KEY_X: pk[0].toString(),
          COMPLIANCE_PUBLIC_KEY_Y: pk[1].toString(),
        },
        "takes the compliance key from a DKG ceremony transcript (COMPLIANCE_CEREMONY_FILE) only",
      ],
      [
        "ceremony bound to another chain",
        { COMPLIANCE_CEREMONY_FILE: otherChainCeremonyFile },
        "does not verify for chain id 31337: transcript is bound to chain id 1",
      ],
      [
        "local compliance fixture",
        {
          COMPLIANCE_CEREMONY_FILE: "",
          LOCAL_TEST_COMPLIANCE_SECRET_KEY: "7",
        },
        "LOCAL_TEST_COMPLIANCE_SECRET_KEY is accepted only on hardhat or localhost, and not under FORCE_LAUNCH_RULES=1",
      ],
      [
        "real multisig verifiers",
        { MULTISIG_VERIFIERS: "real" },
        "MULTISIG_VERIFIERS=real is refused on chain id 31337",
      ],
      [
        "Kage module",
        { KAGE_MODULE: "on" },
        "KAGE_MODULE=on is refused on chain id 31337",
      ],
      [
        "EOA Safe",
        { GUARDIAN_SAFE: eoa },
        `GUARDIAN_SAFE ${eoa} has no code on network hardhat`,
      ],
      [
        "shared Safe owner",
        {
          GUARDIAN_SAFE: await installSafe(
            [govOwners[0], ...randomOwners(2)],
            2,
          ),
        },
        `shares owner(s) ${govOwners[0]}`,
      ],
      [
        "council as an EOA",
        { SECURITY_COUNCIL_SAFE: eoa },
        `SECURITY_COUNCIL_SAFE ${eoa} has no code on network hardhat`,
      ],
      [
        "council that is the Gov Safe",
        { SECURITY_COUNCIL_SAFE: gov },
        `SECURITY_COUNCIL_SAFE and GOV_SAFE are the same address (${gov})`,
      ],
      [
        "council threshold not above the guardian's",
        { SECURITY_COUNCIL_SAFE: await installSafe(randomOwners(5), 2) },
        "holds the DarkPool hard pause and the exit-verifier suspension and must need more signatures than " +
          `GUARDIAN_SAFE ${guardian} (2-of-3)`,
      ],
      [
        "council sharing an owner with the guardian",
        {
          SECURITY_COUNCIL_SAFE: await installSafe(
            [guardianOwners[1], ...randomOwners(4)],
            3,
          ),
        },
        `shares owner(s) ${guardianOwners[1]} with SECURITY_COUNCIL_SAFE`,
      ],
      [
        "council sharing an owner with the Gov Safe",
        {
          SECURITY_COUNCIL_SAFE: await installSafe(
            [govOwners[2], ...randomOwners(4)],
            3,
          ),
        },
        `shares owner(s) ${govOwners[2]} with GOV_SAFE`,
      ],
      [
        "1-of-N Safe",
        { GUARDIAN_SAFE: await installSafe(randomOwners(3), 1) },
        "threshold 1-of-3 is below 2",
      ],
      [
        "Safe module",
        { GOV_SAFE: await installSafe(randomOwners(5), 3, [moduleAddr]) },
        `module(s) enabled: ${moduleAddr}`,
      ],
      [
        "Safe guard",
        {
          GOV_SAFE: await installSafe(randomOwners(5), 3, [], guardAddr),
        },
        `guard ${guardAddr.toLowerCase()} is set`,
      ],
      [
        "official proxy over an unofficial singleton",
        { GUARDIAN_SAFE: imposterProxy },
        `GUARDIAN_SAFE ${imposterProxy} has storage slot 0 ${ethers.zeroPadValue(imposterSingleton, 32)}, which is ` +
          "not an official Safe v1.3.0 or v1.4.1 singleton (SAFE_SINGLETONS); a launch Safe",
      ],
      [
        "getter code with an official singleton in slot 0",
        { GUARDIAN_SAFE: getterCode },
        `GUARDIAN_SAFE ${getterCode} has runtime code hash ${ethers.keccak256(safeCode(guardianOwners, 2))}, which ` +
          "is not an official Safe v1.3.0 or v1.4.1 proxy (SAFE_PROXY_CODE_HASHES); a launch Safe",
      ],
      [
        "missing staking token",
        { STAKING_TOKEN: "" },
        "STAKING_TOKEN is required on network hardhat",
      ],
      [
        "staking and fee tokens without a reviewed row",
        {},
        "chain id 31337 has no USDC/WETH row",
      ],
    ];
    let lastOutput = "";
    for (const [name, overrides, message] of cases) {
      const nonceBefore = await ethers.provider.getTransactionCount(
        deployer.address,
      );
      const r = await quietDeploy({ ...base, ...overrides });
      lastOutput = r.output;
      expect(r.ok, name).to.equal(false);
      expect(r.output, name).to.contain(message);
      expect(r.output, name).to.not.contain("Step 1: Poseidon2");
      expect(
        await ethers.provider.getTransactionCount(deployer.address),
        name,
      ).to.equal(nonceBefore);
    }
    expect(lastOutput).to.contain(
      "FORCE_LAUNCH_RULES=1: launch-chain rules enforced, evaluated for chain id 31337",
    );
    expect(lastOutput).to.contain(
      "GOV_SAFE: v1.4.1 SafeProxy over singleton v1.4.1 SafeL2 (canonical)",
    );
    expect(lastOutput).to.contain(
      "GUARDIAN_SAFE: v1.4.1 SafeProxy over singleton v1.4.1 SafeL2 (canonical)",
    );
    expect(lastOutput).to.contain(
      "SECURITY_COUNCIL_SAFE: v1.4.1 SafeProxy over singleton v1.4.1 SafeL2 (canonical)",
    );
  });
});
