/**
 * Fresh deployment of the Howl pool under governance, from one config file per network.
 *
 * Inputs: deploy-config/<network>.json (or DEPLOY_CONFIG=<file>) holds every network value: role holders, delays,
 * the compliance key source, caps, the Kage and Nox switches, gas limits. scripts/deploy-config.ts lists every input
 * and its file format; an input still holding a "[[JAY: ...]]" placeholder stops the run before any transaction, and
 * an input name set in the environment instead of the file is refused. No secret sits in any config or record.
 *
 * Target: a default run reaches only the local chain 31337. Any other chain id needs DEPLOY_TO_CHAIN_ID=<that id>
 * and a signer supplied at run time (scripts/deploy-target.ts); the network's own hardhat accounts are refused.
 *
 * What it deploys:
 *   - the pool's verifiers from the circuit table computed from contracts/libraries/CircuitIds.sol
 *     (scripts/circuit-table.ts): every live circuit id gets its generated verifier, every rule id starts held shut;
 *   - the Keystore on its two generated verifiers, and a SeededKeystore successor started from the root the live
 *     keystore holds, for the registry's standby;
 *   - the Timelock, the VerifierRegistry (genesis = the table), DarkPool (UUPS, InitParams built from its ABI and
 *     the table), BundleExecutor, GroupBoard and ComplianceRegistry;
 *   - with KAGE_MODULE=on, KageRegistry (UUPS, a solver directory off the settle path) and one KageSettlement for
 *     the one settle verifier;
 *   - with ENTRY_POLICY on, an AssetEntryPolicy administered by the Timelock;
 *   - with NOX_STACK=on, the Nox registry, reward pool, entry point and payment adapter.
 *
 * What it queues: every addition the deployer may not make (the registry's standby keystore, the Kage module
 * registration through the registry, the entry policy's listings and its installation on the pool) is written to the
 * record as one Timelock batch with its operation id, ending with the pool's unpause. Right after the deploy the
 * Guardian Safe soft-pauses the pool and the Gov Safe schedules the batch. The unpause reverts on an unpaused pool,
 * so the batch cannot execute until the pause is in place, and the pool takes no entry until the batch has run.
 *
 * Governance:
 *   - OZ TimelockController (TIMELOCK_MIN_DELAY_SECS, default 7 days: the stage-0 exit window in
 *     GOVERNANCE_STAGES) holds DEFAULT_ADMIN + UPGRADER on every proxy and administers ComplianceRegistry.
 *   - Governance Safe (3-of-5, out-of-band) is the sole proposer, executor and canceller on the
 *     Timelock. OZ grants CANCELLER to every proposer in the constructor, so the holder set is asserted
 *     exhaustively rather than probed address by address.
 *   - Guardian Safe (2-of-3, out-of-band) holds the DarkPool PAUSER role (soft pause: withdraw stays open)
 *     and NOT the Timelock CANCELLER role. The pauser must not be able to veto its own unpause. Its VerifierRegistry
 *     and AssetEntryPolicy powers only restrict.
 *   - Security council Safe (out-of-band) holds every switch that can block an exit: the DarkPool HARD_PAUSER
 *     role, the VerifierRegistry's exit-verifier suspension and its keystore failover. They share one closure episode
 *     of at most 72 h, then a 72 h cooldown. It holds no Timelock role. Off test chains its threshold must exceed the
 *     guardian's and it shares no owner with the guardian Safe or the Gov Safe.
 *   - The deploying key renounces all power before the script exits; every wiring assertion that can be
 *     evaluated beforehand runs in the preflight, so the renounce is the last irreversible act.
 * Off test chains the three Safes have pairwise disjoint owners and none lists another as an owner, each needs a
 * threshold of at least 2, no enabled module and no guard, and each must run the official Safe v1.3.0 or v1.4.1
 * proxy code (SAFE_PROXY_CODE_HASHES) over an official singleton (SAFE_SINGLETONS).
 *
 * Fresh deploy only: the 72 h exit guarantee (one shared closure budget for the hard pause and every exit-verifier
 * suspension) holds for a pool deployed by this script together with its VerifierRegistry. See docs/deploy.md.
 * Upgrade runbook: before any on-chain upgrade, run `validateUpgrade` against the DEPLOYED
 *   .openzeppelin/<network>.json manifest. Every new DarkPool implementation ships with a freshly compiled and freshly
 *   deployed DarkPoolAdmin and DarkPoolModules: they write DarkPool's namespace structs with the field packing compiled
 *   into them.
 *
 * Manual check before a launch deploy (docs/deploy.md): for each of GOV_SAFE, GUARDIAN_SAFE and
 *   SECURITY_COUNCIL_SAFE, read getOwners() and getThreshold() from the chain by hand and compare them with the
 *   intended signer list, confirm the Safe's creation transaction called setup() with `to` the zero address and
 *   empty `data`, read nonce() (0, or every executed transaction a plain call, never a delegatecall), and check the
 *   signers of any owner that is a contract.
 *
 * Run modes (environment, not network values): FORCE_LAUNCH_RULES=1 (a fork rehearsal under 31337 enforces the
 * launch rules), ALLOW_REDEPLOY=true, SKIP_EXPLORER_VERIFY=true, LOG_QUERY_MAX_BLOCKS, DEPLOYMENTS_DIR.
 *
 * Usage:
 *   npx hardhat run scripts/deploy.ts --network localhost
 *   DEPLOY_TO_CHAIN_ID=<id> DEPLOY_SIGNER_KEY_FILE=<file> npx hardhat run scripts/deploy.ts --network <net>
 */

import {
  artifacts,
  config as hardhatConfig,
  ethers,
  network,
  upgrades,
  run,
} from "hardhat";
import * as fs from "fs";
import * as path from "path";
import * as crypto from "crypto";
import { Manifest } from "@openzeppelin/upgrades-core";
import {
  parseTranscript,
  transcriptDigest,
  verifyTranscript,
  type CeremonyTranscript,
} from "@hisoka/wallets/threshold";
import {
  FR_MODULUS,
  GRUMPKIN_ORDER,
  fixedBase,
  isOnCurve,
  isValidKey,
} from "@hisoka/wallets/note";
import { proveComplianceKey } from "@hisoka/prover";
import type { BaseContract, Interface, Signer } from "ethers";
import {
  DARK_POOL_LIBRARIES,
  darkPoolLinkProblems,
  deployDarkPoolLibraries,
  libraryCodeProblems,
  type DarkPoolLibraryName,
} from "./darkpool-libraries";
import {
  CIRCUIT_IDS_SOURCE,
  generatedVerifier,
  complianceKeySlot,
  initFieldOf,
  loadCircuitTable,
  registryStatementLength,
  type CircuitSlot,
  type CircuitTable,
  type VerifierArtifact,
} from "./circuit-table";
import {
  KEY_MANIFEST,
  GROTH16_PROOF_SYSTEM,
  loadCircuitKeys,
  loadHonestProof,
  requireVerifierAnswers,
  requireVerifierKey,
  sha256Hex,
  type HonestProof,
} from "./circuit-keys";
import {
  configReader,
  envReader,
  loadDeployConfig,
  type DeployInput,
  type InputReader,
} from "./deploy-config";
import { resolveDeployTarget, runTimeSigner } from "./deploy-target";
import {
  AssetEntryPolicy__factory,
  DarkPool__factory,
  IPoolGuards__factory,
} from "../typechain-types";

/** A compliance key: a Jubjub point (x, y) = (Edwards y, Edwards x) over the BLS12-381 scalar field. */
export type CompliancePoint = [bigint, bigint];

const DAY = 24n * 60n * 60n;
const FREEZER_ROLE = ethers.id("FREEZER_ROLE");
/**
 * Exit window per governance stage: every queued upgrade waits at least `minDelay`, so users can leave first. Stage 0
 * is a fresh deploy (governance Safe plus security council); stage 1 follows the first audits with a council of at
 * least 8 members acting at 75% or more, most of them outside the team; stage 2 is the frozen kernel, where only
 * modules (verifiers, settlement modules, the compliance key) still change.
 */
export const GOVERNANCE_STAGES = [
  { stage: 0, minDelay: 7n * DAY, recommendedDelay: 7n * DAY },
  { stage: 1, minDelay: 14n * DAY, recommendedDelay: 30n * DAY },
  { stage: 2, minDelay: 30n * DAY, recommendedDelay: 30n * DAY },
] as const;
// A fresh deploy is stage 0. The 2-step DEFAULT_ADMIN transfer delay (AccessControlDefaultAdminRules) matches the
// timelock, because a new admin is a new upgrader.
const DEFAULT_GOVERNANCE_DELAY = GOVERNANCE_STAGES[0].recommendedDelay;
const MIN_GOVERNANCE_DELAY = GOVERNANCE_STAGES[0].minDelay;
const UINT48_MAX = 2n ** 48n - 1n;
// The test chains: the in-process chain, Arbitrum Sepolia, Sepolia and Avalanche Fuji. A delay below the production
// default is a testnet affordance; anywhere else it would hand governance an instant path around the review window.
// Every other launch-chain rule below (fee asset, staking token, stake amounts, compliance key source, Safe owners and
// controls) is likewise relaxed only here.
const IN_PROCESS_CHAIN_ID = 31337n;
const AVALANCHE_FUJI_CHAIN_ID = 43113n;
const SHORT_DELAY_CHAIN_IDS: ReadonlySet<bigint> = new Set([
  IN_PROCESS_CHAIN_ID,
  421614n,
  11155111n,
  AVALANCHE_FUJI_CHAIN_ID,
]);

const UNSTAKE_DELAY = 86400n; // contract minimum (1 day)
const TEST_CHAIN_STAKE = "1";

/**
 * FORCE_LAUNCH_RULES=1 makes the in-process chain enforce every launch-chain refusal, so a fork rehearsal under
 * chain id 31337 rehearses the launch rules rather than the relaxed test-chain ones. Any other non-empty value is
 * refused, so a typo cannot silently fall back to the relaxed rules.
 */
export function launchRulesForced(): boolean {
  const raw = (process.env.FORCE_LAUNCH_RULES ?? "").trim();
  if (raw !== "" && raw !== "1") {
    throw new Error(`FORCE_LAUNCH_RULES=${raw} must be "1" or unset.`);
  }
  return raw === "1";
}

export function isTestChain(chainId: bigint): boolean {
  if (chainId === IN_PROCESS_CHAIN_ID && launchRulesForced()) return false;
  return SHORT_DELAY_CHAIN_IDS.has(chainId);
}

/**
 * ALLOW_SHORT_GOVERNANCE_DELAY=1 is the explicit opt-in for a delay below the stage-0 minimum. It is refused off the
 * test chains and under FORCE_LAUNCH_RULES=1, so a launch can never carry it, and any other value is refused so a typo
 * fails loudly.
 */
export function shortGovernanceDelayAllowed(
  chainId: bigint,
  read: InputReader = envReader,
): boolean {
  const raw = (read("ALLOW_SHORT_GOVERNANCE_DELAY") ?? "").trim();
  if (raw !== "" && raw !== "1") {
    throw new Error(
      `ALLOW_SHORT_GOVERNANCE_DELAY=${raw} must be "1" or unset.`,
    );
  }
  if (raw === "1" && !isTestChain(chainId)) {
    throw new Error(
      `ALLOW_SHORT_GOVERNANCE_DELAY=1 is refused on chain id ${chainId}: the launch rules require the stage-0 ` +
        `exit window of ${MIN_GOVERNANCE_DELAY}s.`,
    );
  }
  return raw === "1";
}

/**
 * The chain id the launch rules are evaluated against. A forced rehearsal on a fork of a launch chain takes the
 * forked chain's token row; a forced run with no fork, or on a fork of a test chain, keeps 31337, which has no
 * token row and so refuses every staking and fee token.
 */
export function launchRulesChainId(
  chainId: bigint,
  forkedChainId: bigint | null,
): bigint {
  if (chainId !== IN_PROCESS_CHAIN_ID || !launchRulesForced()) return chainId;
  if (forkedChainId === null || SHORT_DELAY_CHAIN_IDS.has(forkedChainId)) {
    return chainId;
  }
  return forkedChainId;
}

// Public RPCs cap eth_getLogs ranges (Avalanche Fuji's public endpoint allows 100 blocks), so every log scan from a
// deploy block reads the range in windows no wider than LOG_QUERY_MAX_BLOCKS.
const DEFAULT_LOG_QUERY_MAX_BLOCKS = 100;

export function logQueryMaxBlocks(): number {
  const raw = (process.env.LOG_QUERY_MAX_BLOCKS ?? "").trim();
  if (raw === "") return DEFAULT_LOG_QUERY_MAX_BLOCKS;
  const value = Number(raw);
  if (!Number.isSafeInteger(value) || value < 1) {
    throw new Error(
      `LOG_QUERY_MAX_BLOCKS=${raw} must be a positive integer block count.`,
    );
  }
  return value;
}

interface LogQueryable<E> {
  queryFilter(
    filter: never,
    fromBlock: number,
    toBlock: number,
  ): Promise<readonly E[]>;
}

/** Every log matching `filter` from `fromBlock` to `toBlock` inclusive, read in windows of `maxBlocks`. */
export async function queryFilterChunked<E>(
  contract: LogQueryable<E>,
  filter: unknown,
  fromBlock: number,
  toBlock: number,
  maxBlocks: number = logQueryMaxBlocks(),
): Promise<E[]> {
  if (!Number.isSafeInteger(maxBlocks) || maxBlocks < 1) {
    throw new Error(
      `log query window ${maxBlocks} must be a positive integer.`,
    );
  }
  const events: E[] = [];
  for (let start = fromBlock; start <= toBlock; start += maxBlocks) {
    const end = Math.min(toBlock, start + maxBlocks - 1);
    events.push(...(await contract.queryFilter(filter as never, start, end)));
  }
  return events;
}

export class ForkedNetworkMetadataError extends Error {
  constructor(detail: string) {
    super(
      `hardhat_metadata forkedNetwork is malformed (${detail}); expected null, absent, or { chainId: positive integer }.`,
    );
    this.name = "ForkedNetworkMetadataError";
  }
}

// Hardhat leaves forkedNetwork absent when unforked and anvil answers null, so both read as no fork.
export function forkedChainIdFromMetadata(metadata: unknown): bigint | null {
  if (typeof metadata !== "object" || metadata === null) return null;
  const forkedNetwork: unknown = (metadata as { forkedNetwork?: unknown })
    .forkedNetwork;
  if (forkedNetwork === undefined || forkedNetwork === null) return null;
  if (typeof forkedNetwork !== "object") {
    throw new ForkedNetworkMetadataError(`got ${typeof forkedNetwork}`);
  }
  const chainId: unknown = (forkedNetwork as { chainId?: unknown }).chainId;
  if (
    typeof chainId !== "number" ||
    !Number.isSafeInteger(chainId) ||
    chainId <= 0
  ) {
    throw new ForkedNetworkMetadataError(`chainId ${String(chainId)}`);
  }
  return BigInt(chainId);
}

// Hardhat's own metadata call names the forked chain; a node that does not answer it is rehearsed under its own id.
async function forkedChainId(): Promise<bigint | null> {
  let metadata: unknown;
  try {
    metadata = await ethers.provider.send("hardhat_metadata", []);
  } catch {
    return null;
  }
  return forkedChainIdFromMetadata(metadata);
}

export interface LaunchTokens {
  readonly usdc: string;
  readonly weth: string;
}

// Native Circle USDC (developers.circle.com/stablecoins/usdc-contract-addresses) and the chain's canonical WETH.
// A launch chain missing here is refused until its row is added and reviewed.
const USDC_DECIMALS = 6n;
const WETH_DECIMALS = 18n;
export const LAUNCH_TOKENS: ReadonlyMap<bigint, LaunchTokens> = new Map([
  [
    1n,
    {
      usdc: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
      weth: "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2",
    },
  ],
  [
    10n,
    {
      usdc: "0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85",
      weth: "0x4200000000000000000000000000000000000006",
    },
  ],
  [
    8453n,
    {
      usdc: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
      weth: "0x4200000000000000000000000000000000000006",
    },
  ],
  [
    42161n,
    {
      usdc: "0xaf88d065e77c8cC2239327C5EDb3A432268e5831",
      weth: "0x82aF49447D8a07e3bd95BD0d56f35241523fBab1",
    },
  ],
]);

function launchTokens(chainId: bigint): LaunchTokens {
  const tokens = LAUNCH_TOKENS.get(chainId);
  if (tokens === undefined) {
    throw new Error(
      `chain id ${chainId} has no USDC/WETH row in LAUNCH_TOKENS; add the chain's native USDC and canonical WETH ` +
        "addresses (reviewed) before deploying there.",
    );
  }
  return tokens;
}

/** Off the test chains, refuses any fee asset that is not the chain's USDC; the staking token is never the default. */
export function assertFeeAssets(
  chainId: bigint,
  feeAssets: readonly string[],
  stakingToken: string,
): void {
  if (isTestChain(chainId)) return;
  const { usdc } = launchTokens(chainId);
  if (feeAssets.length === 0) {
    throw new Error(
      `FEE_ASSETS is empty; on chain id ${chainId} it must be USDC ${usdc}.`,
    );
  }
  for (const asset of feeAssets) {
    if (ethers.getAddress(asset) === usdc) continue;
    if (ethers.getAddress(asset) === ethers.getAddress(stakingToken)) {
      throw new Error(
        `FEE_ASSETS entry ${asset} is the staking token; on chain id ${chainId} the Nox fee asset is USDC ${usdc} only.`,
      );
    }
    throw new Error(
      `FEE_ASSETS entry ${asset} is not USDC; on chain id ${chainId} the Nox fee asset is USDC ${usdc} only.`,
    );
  }
}

/** Off the test chains, the staking token is the chain's WETH or USDC, with the decimals that token is known to have. */
export function assertStakingToken(
  chainId: bigint,
  stakingToken: string,
  decimals: bigint,
): void {
  if (isTestChain(chainId)) return;
  const { usdc, weth } = launchTokens(chainId);
  const token = ethers.getAddress(stakingToken);
  const expected =
    token === weth ? WETH_DECIMALS : token === usdc ? USDC_DECIMALS : null;
  if (expected === null) {
    throw new Error(
      `STAKING_TOKEN ${token} is neither WETH ${weth} nor USDC ${usdc} on chain id ${chainId}.`,
    );
  }
  if (decimals !== expected) {
    throw new Error(
      `STAKING_TOKEN ${token} reports ${decimals} decimals, expected ${expected}.`,
    );
  }
}

const TOKEN_AMOUNT_RE = /^[0-9]+(\.[0-9]+)?$/;

function tokenAmount(name: string, raw: string, decimals: bigint): bigint {
  const trimmed = raw.trim();
  if (!TOKEN_AMOUNT_RE.test(trimmed)) {
    throw new Error(
      `${name}=${raw} must be a decimal amount of whole staking tokens, e.g. 1000 or 0.5.`,
    );
  }
  const fraction = trimmed.split(".")[1] ?? "";
  if (BigInt(fraction.length) > decimals) {
    throw new Error(
      `${name}=${raw} has more fractional digits than the staking token's ${decimals} decimals.`,
    );
  }
  const amount = ethers.parseUnits(trimmed, Number(decimals));
  if (amount <= 0n) throw new Error(`${name}=${raw} must be positive.`);
  if (amount > ethers.MaxUint256) throw new Error(`${name} exceeds uint256.`);
  return amount;
}

/**
 * MIN_STAKE and MIN_STAKE_FLOOR in the staking token's base units. NoxRegistry writes the floor once and refuses a
 * stake below it forever, so a unit error (18-decimal literals against a 6-decimal token) cannot be repaired
 * without an upgrade. Required off the test chains; 1 token each by default on them.
 */
export function stakeAmounts(
  chainId: bigint,
  decimals: bigint,
  prefix: "" | "KAGE_" = "",
  input: InputReader = envReader,
): { minStake: bigint; minStakeFloor: bigint } {
  const minStakeName = `${prefix}MIN_STAKE` as const;
  const floorName = `${prefix}MIN_STAKE_FLOOR` as const;
  const read = (name: typeof minStakeName | typeof floorName): bigint => {
    const raw = input(name);
    if (raw === undefined || raw.trim() === "") {
      if (!isTestChain(chainId)) {
        throw new Error(
          `${name} is required on chain id ${chainId}; give it in whole staking tokens.`,
        );
      }
      return tokenAmount(name, TEST_CHAIN_STAKE, decimals);
    }
    return tokenAmount(name, raw, decimals);
  };
  const minStake = read(minStakeName);
  const minStakeFloor = read(floorName);
  if (minStake < minStakeFloor) {
    throw new Error(
      `${minStakeName} (${minStake} base units) is below ${floorName} (${minStakeFloor}); the registry refuses it.`,
    );
  }
  return { minStake, minStakeFloor };
}

export interface SafeOwnership {
  readonly label: string;
  readonly address: string;
  readonly owners: readonly string[];
  readonly threshold: bigint;
}

/**
 * The security council's switches (hard pause, exit-verifier suspension) shut exits, so they must need more
 * signatures than the soft pause, which never does. Off the test chains the council's threshold must exceed the
 * pauser's; returns whether it does.
 */
export function assertPauseSignerSplit(
  chainId: bigint,
  hardPauser: SafeOwnership,
  pauser: SafeOwnership,
): boolean {
  const split = hardPauser.threshold > pauser.threshold;
  if (!split && !isTestChain(chainId)) {
    throw new Error(
      `${hardPauser.label} ${hardPauser.address} (${hardPauser.threshold}-of-${hardPauser.owners.length}) holds the ` +
        `DarkPool hard pause and the exit-verifier suspension and must need more signatures than ` +
        `${pauser.label} ${pauser.address} ` +
        `(${pauser.threshold}-of-${pauser.owners.length}), which holds the soft pause.`,
    );
  }
  return split;
}

/**
 * Owners that sit on both Safes. One shared owner already lets one body contribute to the other's signature, and
 * enough of them let it meet the other's threshold alone, so any overlap between the Gov, guardian and council Safes
 * is refused off the test chains. Returns the shared owners.
 */
export function assertSafeOwnersDisjoint(
  chainId: bigint,
  first: SafeOwnership,
  second: SafeOwnership,
): string[] {
  const firstOwners = new Set(first.owners.map((o) => ethers.getAddress(o)));
  const shared = second.owners
    .map((o) => ethers.getAddress(o))
    .filter((o) => firstOwners.has(o));
  if (shared.length > 0 && !isTestChain(chainId)) {
    throw new Error(
      `${second.label} ${second.address} (${second.threshold}-of-${second.owners.length}) shares owner(s) ` +
        `${shared.join(", ")} with ${first.label} ${first.address} (${first.threshold}-of-${first.owners.length}); ` +
        "the two Safes must have disjoint owners.",
    );
  }
  return shared;
}

/**
 * Safes that list one of the three Safes as an owner. Such an owner signs through EIP-1271 with its own signers, so
 * an owner-address comparison would pass while one body signs for another; refused off the test chains. Returns one
 * "<owner label> owns <safe label>" line per hit.
 */
export function assertNoSafeOwnsAnother(
  chainId: bigint,
  safes: readonly SafeOwnership[],
  safeAddresses: ReadonlyMap<string, string>,
): string[] {
  const labelOf = new Map(
    [...safeAddresses].map(([label, addr]) => [ethers.getAddress(addr), label]),
  );
  const hits: string[] = [];
  for (const safe of safes) {
    for (const owner of safe.owners) {
      const ownerLabel = labelOf.get(ethers.getAddress(owner));
      if (ownerLabel !== undefined)
        hits.push(`${ownerLabel} owns ${safe.label}`);
    }
  }
  if (hits.length > 0 && !isTestChain(chainId)) {
    throw new Error(
      `${hits.join("; ")}: no Safe may list GOV_SAFE, GUARDIAN_SAFE, SECURITY_COUNCIL_SAFE or GUARD_FREEZE_SAFE as an owner.`,
    );
  }
  return hits;
}

/**
 * The security council is a third body: the governance Safe proposes upgrades and the guardian soft-pauses, so
 * either one holding the council's exit-closing switches would merge the roles the split keeps apart.
 */
export function assertCouncilSeparate(
  govSafe: string,
  guardianSafe: string,
  councilSafe: string,
): void {
  for (const [name, other] of [
    ["GOV_SAFE", govSafe],
    ["GUARDIAN_SAFE", guardianSafe],
  ] as const) {
    if (other === councilSafe) {
      throw new Error(
        `SECURITY_COUNCIL_SAFE and ${name} are the same address (${councilSafe}); every switch that can block an ` +
          "exit belongs to the security council alone.",
      );
    }
  }
}

// Safe v1.x storage: the guard sits at keccak256("guard_manager.guard.address"); modules are a linked list read from
// the sentinel. One page is enough, since any enabled module is refused.
const SAFE_ABI = [
  "function getOwners() view returns (address[])",
  "function getThreshold() view returns (uint256)",
  "function getModulesPaginated(address start, uint256 pageSize) view returns (address[] array, address next)",
];
const SAFE_GUARD_SLOT = ethers.id("guard_manager.guard.address");
const SAFE_MODULES_SENTINEL = "0x0000000000000000000000000000000000000001";
const SAFE_MODULES_PAGE = 10;
const MIN_SAFE_THRESHOLD = 2n;

export interface SafeControls extends SafeOwnership {
  readonly modules: readonly string[];
  /** The raw guard storage word; any non-zero word counts as a guard. */
  readonly guardWord: string;
  /** The raw storage word at slot 0, where a Safe proxy keeps its singleton. */
  readonly singletonWord: string;
  /** keccak256 of the address's runtime code. */
  readonly codeHash: string;
}

// Official Safe singletons, from safe-global/safe-deployments at commit b45417dd009957effb3575928941e736f8fd37d1:
// src/assets/v1.3.0/gnosis_safe.json and gnosis_safe_l2.json (canonical and eip155 deployments), and
// src/assets/v1.4.1/safe.json and safe_l2.json (canonical). Each address is listed there for chains 1, 10, 8453
// and 42161. They are CREATE2 deployments, so an address carries the same reviewed code on every chain that has
// it. Both versions keep the guard at the slot SAFE_GUARD_SLOT reads and the modules in the list
// getModulesPaginated walks, which is what assertSafeControls checks. v1.5.0 adds a module guard at another slot
// and is left out until those checks cover it.
export const SAFE_SINGLETONS: ReadonlyMap<string, string> = new Map([
  [
    "0xd9Db270c1B5E3Bd161E8c8503c55cEABeE709552",
    "v1.3.0 GnosisSafe (canonical)",
  ],
  ["0x69f4D1788e39c87893C980c06EdF4b7f686e2938", "v1.3.0 GnosisSafe (eip155)"],
  [
    "0x3E5c63644E683549055b9Be8653de26E0B4CD36E",
    "v1.3.0 GnosisSafeL2 (canonical)",
  ],
  [
    "0xfb1bffC9d739B8D520DaF37dF666da4C687191EA",
    "v1.3.0 GnosisSafeL2 (eip155)",
  ],
  ["0x41675C099F32341bf84BFc5382aF534df5C7461a", "v1.4.1 Safe (canonical)"],
  ["0x29fcB43b46531BcA003ddC8FCB67FFE91900C762", "v1.4.1 SafeL2 (canonical)"],
]);
const SAFE_SINGLETON_SLOT = 0n;

// Official Safe proxy runtime code, by keccak256. A proxy keeps its singleton in slot 0 and has no immutables, so
// every proxy a factory creates carries the same runtime code. Each hash is the runtime left by proxyCreationCode()
// of the proxy factory that safe-global/safe-deployments at commit b45417dd009957effb3575928941e736f8fd37d1 lists
// with its runtime code hash in src/assets/v1.3.0/proxy_factory.json (canonical and eip155, which share code) and
// src/assets/v1.4.1/safe_proxy_factory.json (canonical); the creation code is part of that factory code. Proxies
// those factories created on chains 1, 8453 and 42161 carry the same runtime code. The two versions differ only in
// compiler metadata: both delegate every call to the address in slot 0.
export const SAFE_PROXY_CODE_HASHES: ReadonlyMap<string, string> = new Map([
  [
    "0xb89c1b3bdf2cf8827818646bce9a8f6e372885f8c55e5c07acbd307cb133b000",
    "v1.3.0 GnosisSafeProxy",
  ],
  [
    "0xd7d408ebcd99b2b70be43e20253d6d92a8ea8fab29bd3be7f55b10032331fb4c",
    "v1.4.1 SafeProxy",
  ],
]);

export interface OfficialSafe {
  readonly proxy: string;
  readonly singleton: string;
}

/**
 * Off the test chains, refuses an address that is not an official Safe proxy over an official Safe singleton. Any
 * other code that answers the Safe getters, whatever its slot 0 holds, can report any owners, threshold, modules
 * and guard. The two versions mix freely, since the official migration moves a v1.3.0 proxy onto a v1.4.1 singleton.
 * Returns the proxy and singleton descriptions, or null on a test chain where the address is not one.
 */
export function assertSafeSingleton(
  chainId: bigint,
  safe: SafeControls,
): OfficialSafe | null {
  const word = safe.singletonWord.toLowerCase();
  const highBytesClear = /^0x0{24}[0-9a-f]{40}$/.test(word);
  const singletonAddress = highBytesClear
    ? ethers.getAddress(ethers.dataSlice(word, 12))
    : null;
  const singleton =
    singletonAddress === null
      ? undefined
      : SAFE_SINGLETONS.get(singletonAddress);
  const proxy = SAFE_PROXY_CODE_HASHES.get(safe.codeHash.toLowerCase());
  if (proxy !== undefined && singleton !== undefined) {
    return { proxy, singleton };
  }
  if (isTestChain(chainId)) return null;
  const problems: string[] = [];
  if (proxy === undefined) {
    problems.push(
      `has runtime code hash ${safe.codeHash}, which is not an official Safe v1.3.0 or v1.4.1 proxy ` +
        "(SAFE_PROXY_CODE_HASHES)",
    );
  }
  if (singleton === undefined) {
    problems.push(
      `has storage slot 0 ${safe.singletonWord}, which is not an official Safe v1.3.0 or v1.4.1 singleton ` +
        "(SAFE_SINGLETONS)",
    );
  }
  throw new Error(
    `${safe.label} ${safe.address} ${problems.join(" and ")}; a launch Safe must be a Safe proxy deployed from ` +
      "the official contracts.",
  );
}

/**
 * What lets a Safe act around a quorum of its owners: a threshold below 2 makes one key the whole Safe, an enabled
 * module executes without owner signatures, and a guard can veto or rewrite every Safe transaction. Off the test
 * chains each is refused; on them the problems are returned for a warning.
 */
export function assertSafeControls(
  chainId: bigint,
  safe: SafeControls,
): string[] {
  const problems: string[] = [];
  if (safe.threshold < MIN_SAFE_THRESHOLD) {
    problems.push(
      `threshold ${safe.threshold}-of-${safe.owners.length} is below ${MIN_SAFE_THRESHOLD}`,
    );
  }
  if (safe.modules.length > 0) {
    problems.push(`module(s) enabled: ${safe.modules.join(", ")}`);
  }
  if (safe.guardWord !== ethers.ZeroHash) {
    problems.push(`guard ${ethers.dataSlice(safe.guardWord, 12)} is set`);
  }
  if (problems.length > 0 && !isTestChain(chainId)) {
    throw new Error(
      `${safe.label} ${safe.address} ${problems.join("; ")}; a launch Safe needs a threshold of at least ` +
        `${MIN_SAFE_THRESHOLD}, no module and no guard.`,
    );
  }
  return problems;
}

async function readSafe(
  label: string,
  address: string,
  code: string,
): Promise<SafeControls> {
  const safe = new ethers.Contract(address, SAFE_ABI, ethers.provider);
  try {
    const owners = ((await safe.getOwners()) as string[]).map((o) =>
      ethers.getAddress(o),
    );
    const threshold = BigInt(await safe.getThreshold());
    if (owners.length === 0 || threshold === 0n) {
      throw new Error(`owners ${owners.length}, threshold ${threshold}`);
    }
    const [modules] = (await safe.getModulesPaginated(
      SAFE_MODULES_SENTINEL,
      SAFE_MODULES_PAGE,
    )) as [string[], string];
    return {
      label,
      address,
      owners,
      threshold,
      modules: modules.map((m) => ethers.getAddress(m)),
      guardWord: await ethers.provider.getStorage(address, SAFE_GUARD_SLOT),
      singletonWord: await ethers.provider.getStorage(
        address,
        SAFE_SINGLETON_SLOT,
      ),
      codeHash: ethers.keccak256(code),
    };
  } catch (e) {
    const detail = e instanceof Error ? e.message : String(e);
    throw new Error(
      `${label} ${address} does not answer as a Safe (getOwners/getThreshold/getModulesPaginated): ${detail}`,
    );
  }
}

function fieldCoordinate(name: string, raw: string): bigint {
  let value: bigint;
  try {
    value = BigInt(raw.trim());
  } catch {
    throw new Error(`${name} must be an unsigned decimal or 0x-hex integer.`);
  }
  if (value < 0n || value >= FR_MODULUS) {
    throw new Error(`${name} is outside the BLS12-381 scalar field.`);
  }
  return value;
}

/** A module timestamp bound of 2^32 - 1: the pool reads it as no bound beyond each party's own spend window. */
export const NO_BOUND = 2n ** 32n - 1n;

/**
 * The registration a settlement module is installed with. The counts are the module's own constants, never a copy
 * kept here: Kage spends two notes and mints six (each party's two self-notes and fee note), and its extraCount marks a
 * pair module, which settles two proofs of the one side statement. Both timestamp bounds are open, because the pool
 * already checks each party's proof time against its keystore window and the module refuses an expired side.
 */
export interface ModuleLayout {
  readonly nullifierCount: bigint;
  readonly outputCount: bigint;
  readonly extraCount: bigint;
  readonly maxPast: bigint;
  readonly maxFuture: bigint;
}

/** The counts registerPairModule registers (CircuitIds.sol PAIR_NULLIFIERS, PAIR_OUTPUTS and PAIR_MODULE). */
const PAIR_COUNTS = {
  nullifierCount: 2n,
  outputCount: 6n,
  extraCount: 255n,
} as const;
/** Words of the side statement (CircuitIds.sol PAIR_SIDE_WORDS). */
export const PAIR_SIDE_WORDS = 34;

export async function kageModuleLayout(
  settlement: BaseContract,
): Promise<ModuleLayout> {
  const read = async (name: string): Promise<bigint> =>
    BigInt(await settlement.getFunction(name)());
  const layout = {
    nullifierCount: await read("NULLIFIER_COUNT"),
    outputCount: await read("OUTPUT_COUNT"),
    extraCount: await read("EXTRA_COUNT"),
    maxPast: NO_BOUND,
    maxFuture: NO_BOUND,
  };
  for (const [name, count] of Object.entries(PAIR_COUNTS)) {
    const own = layout[name as keyof typeof PAIR_COUNTS];
    if (own !== count) {
      throw new Error(
        `KageSettlement declares ${name} ${own}; a pair module has ${count}.`,
      );
    }
  }
  return layout;
}

/** "on" deploys the Kage settlement module; refused off the test chains while the Kage launch is parked. */
export function kageModuleEnabled(
  chainId: bigint,
  read: InputReader = envReader,
): boolean {
  const raw = (read("KAGE_MODULE") ?? "").trim();
  if (raw !== "" && raw !== "on" && raw !== "off") {
    throw new Error(`KAGE_MODULE=${raw} must be "on" or "off".`);
  }
  if (raw !== "on") return false;
  if (!isTestChain(chainId)) {
    throw new Error(
      `KAGE_MODULE=on is refused on chain id ${chainId}: the Kage launch is parked, so its registry and module ` +
        "are deployed on test chains only.",
    );
  }
  return true;
}

const KAGE_MIN_EXIT_DELAY = 86400n;
const KAGE_DEFAULT_EXIT_DELAY = 7n * 86400n;

export function kageExitDelay(read: InputReader = envReader): bigint {
  const raw = read("KAGE_EXIT_DELAY_SECS");
  if (raw === undefined || raw.trim() === "") return KAGE_DEFAULT_EXIT_DELAY;
  if (!/^[0-9]+$/.test(raw.trim())) {
    throw new Error(
      `KAGE_EXIT_DELAY_SECS=${raw} must be an unsigned decimal number of seconds.`,
    );
  }
  const value = BigInt(raw.trim());
  if (value < KAGE_MIN_EXIT_DELAY) {
    throw new Error(
      `KAGE_EXIT_DELAY_SECS=${raw} is below the registry minimum of ${KAGE_MIN_EXIT_DELAY}s.`,
    );
  }
  return value;
}

/** A proof of the side statement and its 34 words. */
export interface SideProof {
  readonly proof: string;
  readonly publicInputs: readonly string[];
}

/** What the registry's pair preflight checks a pair verifier with: the two sides of one swap, and a side of another. */
export interface PairPreflight {
  readonly a: SideProof;
  readonly b: SideProof;
  readonly other: SideProof;
}

const PREFLIGHT_SIDES = ["a", "b", "other"] as const;

function sideProof(file: string, name: string, raw: unknown): SideProof {
  const { proof, publicInputs } = (raw ?? {}) as {
    proof?: unknown;
    publicInputs?: unknown;
  };
  const word = /^0x[0-9a-fA-F]{64}$/;
  if (
    typeof proof !== "string" ||
    !/^0x([0-9a-fA-F]{2})+$/.test(proof) ||
    !Array.isArray(publicInputs) ||
    !publicInputs.every((w) => typeof w === "string" && word.test(w))
  ) {
    throw new Error(
      `KAGE_PREFLIGHT_FILE ${file} must hold "a", "b" and "other", each { "proof": "0x<bytes>", "publicInputs": ` +
        `["0x<32 bytes>", ...] }; "${name}" does not.`,
    );
  }
  if (publicInputs.length !== PAIR_SIDE_WORDS) {
    throw new Error(
      `KAGE_PREFLIGHT_FILE ${file}: "${name}" holds ${publicInputs.length} public inputs; the side statement has ` +
        `${PAIR_SIDE_WORDS}.`,
    );
  }
  return { proof, publicInputs: publicInputs as string[] };
}

/** Reads a preflight file: { "a", "b", "other" }, each a side proof with its statement. */
export function readPairPreflight(file: string): PairPreflight {
  let doc: unknown;
  try {
    doc = JSON.parse(fs.readFileSync(file, "utf8"));
  } catch (e) {
    const detail = e instanceof Error ? e.message : String(e);
    throw new Error(
      `KAGE_PREFLIGHT_FILE ${file} cannot be read as JSON: ${detail}`,
    );
  }
  const sides = (doc ?? {}) as Record<string, unknown>;
  const [a, b, other] = PREFLIGHT_SIDES.map((name) =>
    sideProof(file, name, sides[name]),
  );
  return { a, b, other };
}

const REGISTER_MODULE = new ethers.Interface([
  "function registerPairModule(address controller, address pairVerifier, uint32 maxPast, uint32 maxFuture, (bytes proof, bytes32[] publicInputs) a, (bytes proof, bytes32[] publicInputs) b, (bytes proof, bytes32[] publicInputs) other)",
  "function registerSettlementModule(address controller, address moduleVerifier, uint8 nullifierCount, uint8 outputCount, uint8 extraCount, uint32 maxPast, uint32 maxFuture, bytes validProof, bytes32[] validStatement)",
]);

/** The governor's call that registers `settlement` on the pool through the verifier registry's pair preflight. */
export function kageModuleRegistration(
  registry: string,
  settlement: string,
  kageVerifier: string,
  layout: ModuleLayout,
  preflight: PairPreflight,
): GovernanceCall {
  return {
    label: "register the Kage settlement module",
    target: registry,
    value: "0",
    data: REGISTER_MODULE.encodeFunctionData("registerPairModule", [
      settlement,
      kageVerifier,
      layout.maxPast,
      layout.maxFuture,
      ...PREFLIGHT_SIDES.map((name) => [
        preflight[name].proof,
        [...preflight[name].publicInputs],
      ]),
    ]),
  };
}

/** Decodes a registry call as a module registration, for a pair or for one proof; null when it is another call. */
export function decodeModuleRegistration(data: string): {
  readonly controller: string;
  readonly verifier: string;
  readonly layout: ModuleLayout;
} | null {
  const call = REGISTER_MODULE.parseTransaction({ data });
  if (call === null) return null;
  const args = call.args as unknown as Record<string, bigint | string>;
  const pair = call.name === "registerPairModule";
  return {
    controller: ethers.getAddress(String(args.controller)),
    verifier: ethers.getAddress(
      String(pair ? args.pairVerifier : args.moduleVerifier),
    ),
    layout: {
      ...(pair
        ? PAIR_COUNTS
        : {
            nullifierCount: BigInt(args.nullifierCount),
            outputCount: BigInt(args.outputCount),
            extraCount: BigInt(args.extraCount),
          }),
      maxPast: BigInt(args.maxPast),
      maxFuture: BigInt(args.maxFuture),
    },
  };
}

/**
 * Compares the module DarkPool holds for `settlement`, and the registry's record of its verifier, with the layout.
 * Run once the Timelock has executed the registration; a controller registers once.
 */
export async function kageModuleProblems(
  darkPool: BaseContract,
  registry: BaseContract,
  settlement: string,
  kageVerifier: string,
  layout: ModuleLayout,
): Promise<string[]> {
  const m = (await darkPool.getFunction("settlementModule")(settlement)) as {
    verifier: string;
    nullifierCount: bigint;
    outputCount: bigint;
    extraCount: bigint;
    maxPast: bigint;
    maxFuture: bigint;
    active: boolean;
  };
  if (m.verifier === ethers.ZeroAddress) {
    return [`no settlement module is registered for ${settlement}`];
  }
  const problems: string[] = [];
  if (m.verifier !== kageVerifier) {
    problems.push(`module verifier is ${m.verifier}, expected ${kageVerifier}`);
  }
  for (const field of Object.keys(layout) as (keyof ModuleLayout)[]) {
    if (BigInt(m[field]) !== layout[field]) {
      problems.push(`${field} is ${m[field]}, expected ${layout[field]}`);
    }
  }
  if (!m.active) problems.push("module is not active");
  const holder = String(
    await registry.getFunction("settlementModuleOf")(kageVerifier),
  );
  if (ethers.getAddress(holder) !== ethers.getAddress(settlement)) {
    problems.push(
      `the registry records ${holder} as the module of verifier ${kageVerifier}, expected ${settlement}`,
    );
  }
  return problems;
}

/**
 * Canonical coordinates, on Jubjub and of prime order: DarkPool checks the first two itself and takes the order from a
 * proof, because Jubjub has cofactor 8 and every circuit refuses a key outside the prime-order subgroup.
 */
export function assertCompliancePublicKey([x, y]: CompliancePoint): void {
  if (x >= FR_MODULUS || y >= FR_MODULUS) {
    throw new Error(
      "compliance public key has a coordinate outside the BLS12-381 scalar field.",
    );
  }
  if (!isOnCurve({ x, y })) {
    throw new Error("compliance public key is not on the Jubjub curve.");
  }
  if (!isValidKey({ x, y })) {
    throw new Error("compliance public key is not a point of prime order.");
  }
}

export type ComplianceKeySource = "ceremony" | "public-key" | "local-fixture";

export interface ComplianceCeremony {
  readonly file: string;
  readonly serialized: string;
  readonly sha256: string;
  readonly transcript: CeremonyTranscript;
}

export interface ComplianceKey {
  readonly source: ComplianceKeySource;
  readonly pk: CompliancePoint;
  /** Present for the ceremony source; deploy() verifies it against the deploying chain before any transaction. */
  readonly ceremony: ComplianceCeremony | null;
}

function readCeremony(file: string): ComplianceCeremony {
  let serialized: string;
  try {
    serialized = fs.readFileSync(file, "utf8");
  } catch (e) {
    const detail = e instanceof Error ? e.message : String(e);
    throw new Error(
      `COMPLIANCE_CEREMONY_FILE ${file} cannot be read: ${detail}`,
    );
  }
  let transcript: CeremonyTranscript;
  try {
    transcript = parseTranscript(serialized);
  } catch (e) {
    const detail = e instanceof Error ? e.message : String(e);
    throw new Error(
      `COMPLIANCE_CEREMONY_FILE ${file} is not a compliance ceremony transcript: ${detail}`,
    );
  }
  return {
    file,
    serialized,
    sha256: transcriptDigest(serialized),
    transcript,
  };
}

/**
 * Resolves the compliance key from exactly one source. Off the test chains only a DKG ceremony transcript is
 * accepted: the key is the committee's, and no single secret for it exists anywhere.
 */
export async function resolveComplianceKey(
  chainId: bigint,
  isLocal: boolean,
  read: InputReader = envReader,
): Promise<ComplianceKey> {
  const env = (
    name: DeployInput | "COMPLIANCE_SECRET_KEY",
  ): string | undefined => {
    const raw =
      name === "COMPLIANCE_SECRET_KEY" ? process.env[name] : read(name);
    return raw === undefined || raw.trim() === "" ? undefined : raw;
  };
  if (env("COMPLIANCE_SECRET_KEY") !== undefined) {
    throw new Error(
      "COMPLIANCE_SECRET_KEY is not read: the compliance key comes from the DKG ceremony. Run " +
        "scripts/compliance-ceremony.ts and set COMPLIANCE_CEREMONY_FILE.",
    );
  }
  const ceremonyFile = env("COMPLIANCE_CEREMONY_FILE");
  const localFixtureSk = env("LOCAL_TEST_COMPLIANCE_SECRET_KEY");
  const pkX = env("COMPLIANCE_PUBLIC_KEY_X");
  const pkY = env("COMPLIANCE_PUBLIC_KEY_Y");
  if ((pkX === undefined) !== (pkY === undefined)) {
    throw new Error(
      "Set both COMPLIANCE_PUBLIC_KEY_X and COMPLIANCE_PUBLIC_KEY_Y, or neither.",
    );
  }
  const sources = [ceremonyFile, pkX, localFixtureSk].filter(
    (v) => v !== undefined,
  ).length;
  if (sources > 1) {
    throw new Error(
      "Set one compliance key source (COMPLIANCE_CEREMONY_FILE, COMPLIANCE_PUBLIC_KEY_X/Y or " +
        "LOCAL_TEST_COMPLIANCE_SECRET_KEY), not both.",
    );
  }
  if (localFixtureSk !== undefined && !isLocal) {
    throw new Error(
      "LOCAL_TEST_COMPLIANCE_SECRET_KEY is accepted only on hardhat or localhost, and not under FORCE_LAUNCH_RULES=1.",
    );
  }
  if (ceremonyFile !== undefined) {
    const ceremony = readCeremony(ceremonyFile);
    const pk: CompliancePoint = [
      ceremony.transcript.complianceKey.x,
      ceremony.transcript.complianceKey.y,
    ];
    assertCompliancePublicKey(pk);
    return { source: "ceremony", pk, ceremony };
  }
  if (!isTestChain(chainId)) {
    throw new Error(
      `chain id ${chainId} takes the compliance key from a DKG ceremony transcript (COMPLIANCE_CEREMONY_FILE) only; ` +
        "a bare public key or a local fixture is accepted only on test chains.",
    );
  }
  if (pkX !== undefined && pkY !== undefined) {
    const pk: CompliancePoint = [
      fieldCoordinate("COMPLIANCE_PUBLIC_KEY_X", pkX),
      fieldCoordinate("COMPLIANCE_PUBLIC_KEY_Y", pkY),
    ];
    assertCompliancePublicKey(pk);
    return { source: "public-key", pk, ceremony: null };
  }
  if (localFixtureSk === undefined) {
    throw new Error(
      "No compliance key source. Run scripts/compliance-ceremony.ts and set COMPLIANCE_CEREMONY_FILE (on a test " +
        "chain COMPLIANCE_PUBLIC_KEY_X/Y also works, and LOCAL_TEST_COMPLIANCE_SECRET_KEY on hardhat/localhost).",
    );
  }
  let rawSk: bigint;
  try {
    rawSk = BigInt(localFixtureSk);
  } catch {
    throw new Error(
      "LOCAL_TEST_COMPLIANCE_SECRET_KEY must be an unsigned decimal or hexadecimal integer.",
    );
  }
  if (rawSk <= 0n) {
    throw new Error("LOCAL_TEST_COMPLIANCE_SECRET_KEY must be positive.");
  }
  const sk = rawSk % GRUMPKIN_ORDER;
  if (sk === 0n) {
    throw new Error("LOCAL_TEST_COMPLIANCE_SECRET_KEY reduces to zero.");
  }
  const pk = await fixedBase(sk);
  return {
    source: "local-fixture",
    pk: [pk.x, pk.y],
    ceremony: null,
  };
}

/**
 * The ComplianceRegistry's t and n. With a ceremony they are the transcript's, and an explicit env value that
 * disagrees is refused rather than silently overridden.
 */
export function committeeShape(
  compliance: ComplianceKey,
  read: InputReader = envReader,
): {
  readonly threshold: bigint;
  readonly committeeSize: bigint;
} {
  const threshold = positiveUint256("COMPLIANCE_THRESHOLD", "3", read);
  const committeeSize = positiveUint256("COMPLIANCE_COMMITTEE_SIZE", "5", read);
  if (compliance.ceremony === null) {
    if (threshold > committeeSize) {
      throw new Error(
        "COMPLIANCE_THRESHOLD must not exceed COMPLIANCE_COMMITTEE_SIZE.",
      );
    }
    return { threshold, committeeSize };
  }
  const t = BigInt(compliance.ceremony.transcript.threshold);
  const n = BigInt(compliance.ceremony.transcript.committeeSize);
  for (const [name, value, expected] of [
    ["COMPLIANCE_THRESHOLD", threshold, t],
    ["COMPLIANCE_COMMITTEE_SIZE", committeeSize, n],
  ] as const) {
    const explicit = (read(name) ?? "").trim() !== "";
    if (explicit && value !== expected) {
      throw new Error(
        `${name}=${value} disagrees with the ceremony transcript (${expected}); unset it or run a matching ceremony.`,
      );
    }
  }
  return { threshold: t, committeeSize: n };
}

/** Re-checks the whole transcript (proofs, derived key, chain binding) before anything is deployed against it. */
export async function verifyComplianceCeremony(
  compliance: ComplianceKey,
  chainId: bigint,
): Promise<void> {
  if (compliance.ceremony === null) return;
  let verifiedKey: { readonly x: bigint; readonly y: bigint };
  try {
    const verified = await verifyTranscript(compliance.ceremony.transcript, {
      chainId,
    });
    verifiedKey = verified.complianceKey;
  } catch (e) {
    const detail = e instanceof Error ? e.message : String(e);
    throw new Error(
      `COMPLIANCE_CEREMONY_FILE ${compliance.ceremony.file} does not verify for chain id ${chainId}: ${detail}`,
    );
  }
  if (
    verifiedKey.x !== compliance.pk[0] ||
    verifiedKey.y !== compliance.pk[1]
  ) {
    throw new Error(
      `COMPLIANCE_CEREMONY_FILE ${compliance.ceremony.file} verified to a different key than it records.`,
    );
  }
}

// EIP-1967 storage slots.
const IMPL_SLOT =
  "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc";
const ADMIN_SLOT =
  "0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103";

const DEFAULT_ADMIN_ROLE = ethers.ZeroHash;

function requireSafeAddress(name: DeployInput, read: InputReader): string {
  const raw = read(name);
  if (!raw) {
    throw new Error(
      `${name} is not set; give the Safe address in the network's deploy config.`,
    );
  }
  if (!ethers.isAddress(raw)) {
    throw new Error(`${name}=${raw} is not a valid address.`);
  }
  const addr = ethers.getAddress(raw);
  if (addr === ethers.ZeroAddress) {
    throw new Error(`${name} must be non-zero.`);
  }
  return addr;
}

function optionalAddress(name: DeployInput, read: InputReader): string | null {
  const raw = read(name);
  if (raw === undefined || raw.trim() === "") return null;
  if (!ethers.isAddress(raw)) {
    throw new Error(`${name} is not a valid address: ${raw}`);
  }
  const address = ethers.getAddress(raw);
  if (address === ethers.ZeroAddress) {
    throw new Error(`${name} must be non-zero.`);
  }
  return address;
}

function configuredFeeAssets(
  isLocal: boolean,
  read: InputReader,
): string[] | null {
  const raw = read("FEE_ASSETS");
  if (raw === undefined || raw.trim() === "") {
    if (!isLocal) {
      throw new Error(
        `FEE_ASSETS is required on network ${network.name}; supply the supported fee-token addresses explicitly.`,
      );
    }
    return null;
  }
  const assets = raw.split(",").map((asset) => {
    const candidate = asset.trim();
    if (!ethers.isAddress(candidate)) {
      throw new Error(
        `FEE_ASSETS contains an invalid ERC20 address: ${candidate}`,
      );
    }
    const address = ethers.getAddress(candidate);
    if (address === ethers.ZeroAddress) {
      throw new Error(
        `FEE_ASSETS contains an invalid ERC20 address: ${candidate}`,
      );
    }
    return address;
  });
  const seen = new Set<string>();
  for (const asset of assets) {
    const key = asset.toLowerCase();
    if (seen.has(key)) {
      throw new Error(
        `FEE_ASSETS contains a duplicate ERC20 address: ${asset}`,
      );
    }
    seen.add(key);
  }
  return assets;
}

function positiveUint256(
  name: DeployInput,
  fallback: string,
  read: InputReader,
): bigint {
  let value: bigint;
  try {
    value = BigInt(read(name) ?? fallback);
  } catch {
    throw new Error(`${name} must be an unsigned decimal integer.`);
  }
  if (value <= 0n) throw new Error(`${name} must be positive.`);
  if (value > ethers.MaxUint256) {
    throw new Error(`${name} exceeds uint256.`);
  }
  return value;
}

function governanceDelay(
  name: DeployInput,
  max: bigint,
  read: InputReader,
): bigint {
  const raw = read(name);
  if (raw === undefined || raw.trim() === "") return DEFAULT_GOVERNANCE_DELAY;
  if (!/^[0-9]+$/.test(raw.trim())) {
    throw new Error(
      `${name}=${raw} must be an unsigned decimal number of seconds.`,
    );
  }
  const value = BigInt(raw.trim());
  if (value > max) throw new Error(`${name}=${raw} exceeds ${max}.`);
  return value;
}

/**
 * Reads TIMELOCK_MIN_DELAY_SECS and ADMIN_TRANSFER_DELAY_SECS. A delay below the stage-0 minimum needs
 * ALLOW_SHORT_GOVERNANCE_DELAY=1, which only SHORT_DELAY_CHAIN_IDS accept.
 */
export function governanceDelays(
  chainId: bigint,
  read: InputReader = envReader,
): {
  timelockMinDelay: bigint;
  adminTransferDelay: bigint;
} {
  const timelockMinDelay = governanceDelay(
    "TIMELOCK_MIN_DELAY_SECS",
    ethers.MaxUint256,
    read,
  );
  const adminTransferDelay = governanceDelay(
    "ADMIN_TRANSFER_DELAY_SECS",
    UINT48_MAX,
    read,
  );
  const shortAllowed = shortGovernanceDelayAllowed(chainId, read);
  for (const [name, value] of [
    ["TIMELOCK_MIN_DELAY_SECS", timelockMinDelay],
    ["ADMIN_TRANSFER_DELAY_SECS", adminTransferDelay],
  ] as const) {
    if (value >= MIN_GOVERNANCE_DELAY) continue;
    if (!isTestChain(chainId)) {
      throw new Error(
        `${name}=${value} is below the ${MIN_GOVERNANCE_DELAY}s stage-0 exit window, which is accepted ` +
          `only on chain ids ${[...SHORT_DELAY_CHAIN_IDS].join(", ")} (this is ${chainId}).`,
      );
    }
    if (!shortAllowed) {
      throw new Error(
        `${name}=${value} is below the ${MIN_GOVERNANCE_DELAY}s stage-0 exit window; set ` +
          `ALLOW_SHORT_GOVERNANCE_DELAY=1 to accept it on test chain ${chainId}.`,
      );
    }
  }
  return { timelockMinDelay, adminTransferDelay };
}

/** A contract the deploy places once by its source: a generated verifier or the reverting stub. */
export interface Deployable {
  readonly source: string;
  readonly contract: string;
  /** The record's label, and with its first letter lowered the key in the record's `contracts`. */
  readonly name: string;
}

const CONTRACTS_ROOT = path.join(__dirname, "..");

function requireGenerated(stem: string, circuit: string): VerifierArtifact {
  const spec = generatedVerifier(CONTRACTS_ROOT, stem, circuit);
  if (spec === null) {
    throw new Error(
      `contracts/verifiers/${stem}.sol is missing; regenerate the verifiers before deploying.`,
    );
  }
  return spec;
}

/** The keystore's two verifiers and the Kage side verifier: generated like the circuit verifiers, outside the pool's
 *  circuit table (the keystore is its own contract, and the Kage verifier serves a settlement module). */
export const KEYSTORE_REGISTER_VERIFIER = requireGenerated(
  "KeystoreRegisterVerifier",
  "keystore_register",
);
export const KEYSTORE_ROTATE_VERIFIER = requireGenerated(
  "KeystoreRotateVerifier",
  "keystore_rotate",
);
export const KAGE_VERIFIER = requireGenerated("KageSideVerifier", "kage_side");
export const REVERTING_VERIFIER: Deployable = {
  source: "contracts/verifiers-stub/RevertingVerifier.sol",
  contract: "RevertingVerifier",
  name: "RevertingVerifier",
};

export function recordKey(spec: Deployable): string {
  return `${spec.name.charAt(0).toLowerCase()}${spec.name.slice(1)}`;
}

/** Keystore root window: how long a superseded keystore root stays spendable (the real-proof suites' 6 h). */
export const DEFAULT_KEYSTORE_ROOT_WINDOW = 6n * 60n * 60n;
const KEYSTORE_NOW_TOLERANCE = 15n * 60n;
const KEYSTORE_ROTATION_DELAY = 48n * 60n * 60n;

export function keystoreRootWindow(read: InputReader = envReader): bigint {
  const raw = (read("KEYSTORE_ROOT_WINDOW_SECS") ?? "").trim();
  if (raw === "") return DEFAULT_KEYSTORE_ROOT_WINDOW;
  if (!/^[0-9]+$/.test(raw)) {
    throw new Error(
      `KEYSTORE_ROOT_WINDOW_SECS=${raw} must be an unsigned decimal number of seconds.`,
    );
  }
  const value = BigInt(raw);
  if (value < KEYSTORE_NOW_TOLERANCE || value > KEYSTORE_ROTATION_DELAY) {
    throw new Error(
      `KEYSTORE_ROOT_WINDOW_SECS=${raw} is outside the Keystore's range ${KEYSTORE_NOW_TOLERANCE}..${KEYSTORE_ROTATION_DELAY}s.`,
    );
  }
  return value;
}

/** Gas limit per transaction label; `default` covers every label not named. */
export type GasLimits = Readonly<Record<string, bigint>>;

/**
 * GAS_LIMITS from the config: { "default": <gas>, "<label>": <gas>, ... }. Off the local chain a default is
 * required, so every transaction carries an explicit limit and none depends on the node's estimate (gas schedules
 * that price state creation differently, such as EIP-8037, make an estimate from another schedule wrong).
 */
export function gasLimits(
  local: boolean,
  read: InputReader = envReader,
): GasLimits {
  const raw = read("GAS_LIMITS");
  if (raw === undefined || raw.trim() === "") {
    if (!local) {
      throw new Error(
        'GAS_LIMITS is required off the local chain: { "default": <gas>, "<label>": <gas> } in the deploy config.',
      );
    }
    return {};
  }
  let doc: unknown;
  try {
    doc = JSON.parse(raw);
  } catch {
    throw new Error(
      `GAS_LIMITS must be a JSON object of gas limits, got ${raw}.`,
    );
  }
  if (typeof doc !== "object" || doc === null || Array.isArray(doc)) {
    throw new Error(
      `GAS_LIMITS must be a JSON object of gas limits, got ${raw}.`,
    );
  }
  const limits: Record<string, bigint> = {};
  for (const [label, value] of Object.entries(doc)) {
    if (
      typeof value !== "number" ||
      !Number.isSafeInteger(value) ||
      value < 21000
    ) {
      throw new Error(
        `GAS_LIMITS.${label}=${String(value)} must be a whole gas amount of at least 21000.`,
      );
    }
    limits[label] = BigInt(value);
  }
  if (!local && limits.default === undefined) {
    throw new Error(
      "GAS_LIMITS needs a default off the local chain, so every transaction carries an explicit limit.",
    );
  }
  return limits;
}

/** The overrides one labelled transaction carries: its own limit, else the default, else none (local estimate). */
export function txOverrides(
  limits: GasLimits,
  label: string,
): { gasLimit?: bigint } {
  const limit = limits[label] ?? limits.default;
  return limit === undefined ? {} : { gasLimit: limit };
}

const DEV_STAKING_TOKEN_DECIMALS = 18n;

async function tokenDecimals(label: string, token: string): Promise<bigint> {
  const erc20 = new ethers.Contract(
    token,
    ["function decimals() view returns (uint8)"],
    ethers.provider,
  );
  try {
    return BigInt(await erc20.decimals());
  } catch (e) {
    const detail = e instanceof Error ? e.message : String(e);
    throw new Error(`${label} ${token} does not answer decimals(): ${detail}`);
  }
}

const COMPLIANCE_SOURCE_LABELS: Readonly<Record<ComplianceKeySource, string>> =
  {
    ceremony:
      "Using the compliance key from the verified DKG ceremony transcript; its shares stay with the participants",
    "public-key":
      "Using the supplied compliance public key; no compliance secret exists on this machine",
    "local-fixture": "Using deterministic local test compliance keypair",
  };

// Circuit provenance is the point of the record, so off local a missing constraint system is an abort; one that is not
// the system the verifier's key was made for is an abort everywhere.
function constraintSystemHash(
  r1cs: { readonly file: string; readonly sha256: string },
  required: boolean,
): string {
  const file = path.join(CONTRACTS_ROOT, r1cs.file);
  if (!fs.existsSync(file)) {
    if (required) {
      throw new Error(
        `constraint system ${r1cs.file} is missing; build packages/circuits-circom before deploying, or the ` +
          `deployment record cannot record what was deployed.`,
      );
    }
    return "NOT_FOUND";
  }
  const sha256 = sha256Hex(file);
  if (sha256 !== r1cs.sha256) {
    throw new Error(
      `constraint system ${r1cs.file} has sha256 ${sha256}, ${KEY_MANIFEST} made its key for ${r1cs.sha256}.`,
    );
  }
  return sha256;
}

/** Every key the manifest can hold comes from a setup on one machine, and whoever ran it can prove false statements:
 *  such keys go on the in-process chain alone, and not under the launch rules. */
export function requireTestKeysAllowed(chainId: bigint): void {
  if (chainId !== IN_PROCESS_CHAIN_ID || launchRulesForced()) {
    throw new Error(
      `${KEY_MANIFEST} holds test keys, which only chain id ${IN_PROCESS_CHAIN_ID} accepts, without ` +
        `FORCE_LAUNCH_RULES=1 (this is ${chainId}).`,
    );
  }
}

async function tryVerify(
  address: string,
  constructorArgs: unknown[],
  contract?: string,
): Promise<void> {
  if (network.name === "hardhat" || network.name === "localhost") return;
  try {
    await run("verify:verify", {
      address,
      constructorArguments: constructorArgs,
      contract,
    });
    console.log(`  Verified ${address}`);
  } catch (e: unknown) {
    const msg = e instanceof Error ? e.message : String(e);
    console.log(`  Verify ${address}: ${msg}`);
  }
}

/**
 * The UUPS storage-layout manifest for THIS network, located by upgrades-core itself. It names the file from its
 * own chain table (`arbitrum-sepolia.json` for 421614, `unknown-<chainId>.json` for a chain it does not know) and
 * keeps an anvil or hardhat instance's manifest in the OS temp dir, so a name derived from the Hardhat network
 * name misses the file on every chain the table knows. The manifest must list every proxy this run deployed:
 * the record is what a future upgrade trusts as its storage-compat anchor, and a manifest without these proxies
 * belongs to some other deployment.
 *
 * Returns null only when the manifest is optional and does not list the proxies.
 */
async function readManifest(
  proxies: readonly string[],
  required: boolean,
): Promise<unknown> {
  const manifest = await Manifest.forNetwork(network.provider);
  const data = await manifest.read();
  const listed = new Set(
    data.proxies.map((proxy) => ethers.getAddress(proxy.address)),
  );
  const missing = proxies.filter(
    (proxy) => !listed.has(ethers.getAddress(proxy)),
  );
  if (missing.length === 0) return data;
  if (required) {
    throw new Error(
      `storage-layout manifest ${manifest.file} does not list the proxies deployed in this run ` +
        `(${missing.join(", ")}). The upgrade runbook treats it as the authoritative pre-upgrade compat ` +
        `anchor, so it must ride in the deployment record.`,
    );
  }
  return null;
}

async function slot(addr: string, s: string): Promise<string> {
  const raw = await ethers.provider.getStorage(addr, s);
  return ethers.getAddress("0x" + raw.slice(-40));
}

export interface RoleExpectation {
  readonly name: string;
  readonly role: string;
  readonly holders: readonly string[];
}

/**
 * Compares every current holder of every role on an AccessControl contract with `expected`. The candidates are
 * every account a RoleGranted event since `fromBlock` names, plus the expected holders and `probe`, each confirmed
 * with hasRole: a revoked grant drops out, a lagging log index cannot hide an expected holder, and a role missing
 * from `expected` must have no holder at all.
 */
export async function roleHolderProblems(
  label: string,
  contract: BaseContract,
  fromBlock: number,
  expected: readonly RoleExpectation[],
  probe: ReadonlyMap<string, string>,
): Promise<string[]> {
  const candidates = new Map<string, Set<string>>();
  const add = (role: string, account: string): void => {
    const accounts = candidates.get(role) ?? new Set<string>();
    accounts.add(ethers.getAddress(account));
    candidates.set(role, accounts);
  };
  for (const entry of expected) {
    for (const holder of entry.holders) add(entry.role, holder);
    for (const account of probe.keys()) add(entry.role, account);
  }
  for (const event of await queryFilterChunked(
    contract,
    contract.getEvent("RoleGranted"),
    fromBlock,
    await ethers.provider.getBlockNumber(),
  )) {
    if ("args" in event) {
      add(
        String(event.args.getValue("role")),
        String(event.args.getValue("account")),
      );
    }
  }
  const hasRole = contract.getFunction("hasRole");
  const describe = (accounts: ReadonlySet<string>): string =>
    `{${[...accounts].map((a) => probe.get(a) ?? a).join(", ") || "nobody"}}`;
  const problems: string[] = [];
  for (const [role, accounts] of candidates) {
    const entry = expected.find((e) => e.role === role);
    const want = new Set(
      (entry?.holders ?? []).map((a) => ethers.getAddress(a)),
    );
    const held = await Promise.all(
      [...accounts].map(
        async (account) =>
          [account, Boolean(await hasRole(role, account))] as const,
      ),
    );
    const holders = new Set(held.filter(([, has]) => has).map(([a]) => a));
    const same =
      holders.size === want.size && [...want].every((a) => holders.has(a));
    if (!same) {
      problems.push(
        `${label}.${entry?.name ?? `role ${role}`} is held by ${describe(holders)}, expected ${describe(want)}`,
      );
    }
  }
  return problems;
}

/** Retries a read-only step on a transient RPC error; a returned result, good or bad, is final. */
async function withRetries<T>(
  what: string,
  body: () => Promise<T>,
): Promise<T> {
  for (let attempt = 1; ; attempt++) {
    try {
      return await body();
    } catch (e) {
      if (attempt >= 3) throw e;
      const detail = e instanceof Error ? e.message : String(e);
      console.log(
        `  ${what} failed (attempt ${attempt}/3): ${detail}; retrying in 5s...`,
      );
      await new Promise((resolve) => setTimeout(resolve, 5000));
    }
  }
}

/**
 * Off local, a second run would deploy a separate contract set and repoint `<network>-latest.json`, which the
 * governance scripts and every downstream config read by default. Refused unless ALLOW_REDEPLOY=true.
 */
export function assertNoPriorDeployment(
  latestFile: string,
  isLocal: boolean,
): void {
  if (isLocal || !fs.existsSync(latestFile)) return;
  if (process.env.ALLOW_REDEPLOY === "true") {
    console.log(
      `  WARNING: ${latestFile} exists; ALLOW_REDEPLOY=true deploys a second contract set and repoints it.`,
    );
    return;
  }
  throw new Error(
    `${latestFile} already records a deployment on ${network.name}. Running again deploys a second, separate ` +
      "contract set and repoints the latest record at it. Set ALLOW_REDEPLOY=true to do that deliberately.",
  );
}

/**
 * The record base name for one run: the network, the UTC time to the millisecond and a random suffix,
 * so two runs never share a name, even in the same millisecond or across machines writing to one directory.
 */
export function deploymentBaseName(
  networkName: string,
  now: Date = new Date(),
  suffix: string = crypto.randomBytes(4).toString("hex"),
): string {
  const stamp = now.toISOString().replace(/[:.]/g, "-").slice(0, 23);
  return `${networkName}-${stamp}-${suffix}`;
}

/**
 * Creates `file` and refuses if it already exists: a record, a ceremony transcript or a participant's share from
 * another run is never overwritten, since a lost share brings its holder's committee closer to losing the key.
 */
export function writeNewFile(
  file: string,
  content: string,
  mode: number = 0o666,
): void {
  try {
    fs.writeFileSync(file, content, { flag: "wx", mode });
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === "EEXIST") {
      throw new Error(
        `${file} already exists; refusing to overwrite another deployment's file. Re-run to get a fresh name.`,
      );
    }
    throw e;
  }
}

/** Narrowed to what a mis-wiring needs, so the test seams cannot be used to reach anything else. */
export interface MisWiringContext {
  readonly grantCanceller: (account: string) => Promise<void>;
  readonly grantTimelockRole: (role: string, account: string) => Promise<void>;
  readonly cancellerRole: string;
  readonly proposerRole: string;
  readonly executorRole: string;
  readonly govSafe: string;
  readonly guardianSafe: string;
  readonly securityCouncilSafe: string;
  readonly deployer: string;
}

export interface DeployOptions {
  /**
   * Runs after governance wiring and before the preflight. It exists so a test can deliberately
   * mis-wire the topology and prove the preflight aborts AHEAD of the renounce, which is the property
   * the preflight exists for and which cannot be observed from the outside any other way.
   */
  readonly afterGovernanceWiring?: (context: MisWiringContext) => Promise<void>;
  /**
   * Runs after the preflight and before the renounce: the window in which the deployer key still administers
   * the Timelock. A test uses it to prove the post-renounce re-check catches a grant made in that window.
   */
  readonly beforeRenounce?: (context: MisWiringContext) => Promise<void>;
}

export interface DeployResult {
  readonly deployment: Record<string, unknown>;
  readonly deployFile: string;
  readonly ceremonyFile: string | null;
}

/** One call the Timelock makes after the deploy, through the Gov Safe and the governance delay. */
export interface GovernanceCall {
  readonly label: string;
  readonly target: string;
  readonly value: string;
  readonly data: string;
}

/** The Timelock batch the Gov Safe schedules for the queued calls, with its operation id. */
export interface GovernanceBatch {
  readonly targets: readonly string[];
  readonly values: readonly string[];
  readonly payloads: readonly string[];
  readonly predecessor: string;
  readonly salt: string;
  readonly operationId: string;
}

export function governanceBatch(
  calls: readonly GovernanceCall[],
  salt: string,
): GovernanceBatch {
  const targets = calls.map((c) => c.target);
  const values = calls.map((c) => c.value);
  const payloads = calls.map((c) => c.data);
  const predecessor = ethers.ZeroHash;
  const operationId = ethers.keccak256(
    ethers.AbiCoder.defaultAbiCoder().encode(
      ["address[]", "uint256[]", "bytes[]", "bytes32", "bytes32"],
      [targets, values, payloads, predecessor, salt],
    ),
  );
  return { targets, values, payloads, predecessor, salt, operationId };
}

export type EntryPolicyMode = "off" | "allowlist" | "denylist";

export interface EntryPolicyInputs {
  readonly mode: EntryPolicyMode;
  /** Pool-balance cap per asset in raw token units (uint128); 0 is uncapped and accepted on the local chain only. */
  readonly caps: ReadonlyMap<string, bigint>;
}

const UINT128_MAX = 2n ** 128n - 1n;

/**
 * ENTRY_POLICY ("off", "allowlist" or "denylist"; required off the local chain) and ENTRY_CAPS
 * ({ "<token>": "<raw cap>" }): the AssetEntryPolicy the pool consults when tokens enter. Its admin is the Timelock,
 * so the listings and the pool's `setAssetPolicy` are queued governance calls. Only "allowlist" lets an adaptor action
 * return more than one asset, each of them listed here; under "denylist" or "off" the pool completes one per action.
 */
export function entryPolicyInputs(
  local: boolean,
  read: InputReader = envReader,
): EntryPolicyInputs {
  const rawMode = (read("ENTRY_POLICY") ?? "").trim();
  if (rawMode === "" && !local) {
    throw new Error(
      'ENTRY_POLICY is required off the local chain: "allowlist", "denylist" or "off".',
    );
  }
  const mode = (rawMode === "" ? "off" : rawMode) as EntryPolicyMode;
  if (!["off", "allowlist", "denylist"].includes(mode)) {
    throw new Error(
      `ENTRY_POLICY=${rawMode} must be "allowlist", "denylist" or "off".`,
    );
  }
  const rawCaps = (read("ENTRY_CAPS") ?? "").trim();
  const caps = new Map<string, bigint>();
  if (rawCaps !== "") {
    let doc: unknown;
    try {
      doc = JSON.parse(rawCaps);
    } catch {
      throw new Error(
        `ENTRY_CAPS must be a JSON object { "<token>": "<raw cap>" }, got ${rawCaps}.`,
      );
    }
    if (typeof doc !== "object" || doc === null || Array.isArray(doc)) {
      throw new Error(
        `ENTRY_CAPS must be a JSON object { "<token>": "<raw cap>" }, got ${rawCaps}.`,
      );
    }
    for (const [token, cap] of Object.entries(doc)) {
      if (
        !ethers.isAddress(token) ||
        ethers.getAddress(token) === ethers.ZeroAddress
      ) {
        throw new Error(`ENTRY_CAPS key ${token} is not a token address.`);
      }
      if (typeof cap !== "string" || !/^[0-9]+$/.test(cap)) {
        throw new Error(
          `ENTRY_CAPS.${token}=${String(cap)} must be a decimal string of raw token units.`,
        );
      }
      const value = BigInt(cap);
      if (value > UINT128_MAX) {
        throw new Error(`ENTRY_CAPS.${token}=${cap} exceeds uint128.`);
      }
      if (value === 0n && !local) {
        throw new Error(
          `ENTRY_CAPS.${token}=0 would list the asset uncapped (AssetEntryPolicy reads 0 as no cap); give its raw-unit cap.`,
        );
      }
      const address = ethers.getAddress(token);
      if (caps.has(address)) {
        throw new Error(`ENTRY_CAPS lists ${address} twice.`);
      }
      caps.set(address, value);
    }
  }
  if (mode === "off" && caps.size > 0) {
    throw new Error("ENTRY_CAPS needs an ENTRY_POLICY other than off.");
  }
  if (mode === "allowlist" && caps.size === 0) {
    throw new Error(
      "ENTRY_POLICY=allowlist with no ENTRY_CAPS would refuse every deposit; list the launch assets.",
    );
  }
  return { mode, caps };
}

/** The exit guards a deploy installs: per-deposit caps, the outflow limits with their exit queue, and the freeze. */
export const GUARD_INPUTS = [
  "GUARD_PER_DEPOSIT_CAPS",
  "GUARD_OUTFLOW_LIMITS",
  "GUARD_EXIT_QUEUE_DELAY_SECS",
  "GUARD_FREEZE_SAFE",
  "GUARD_FREEZE_TRIGGERS",
  "GUARD_FREEZE_SUNSET_SECS",
  "GUARD_FREEZE_KEY_ROOT",
] as const satisfies readonly DeployInput[];

/** ExitQueue's constructor bound (EXIT_QUEUE_MAX_DELAY): a booked payout never waits longer than the closure budget. */
export const EXIT_QUEUE_MAX_DELAY_SECS = 72n * 60n * 60n;
/** OutflowLedger's FREEZE_POWER_LIFETIME: the freeze power's sunset is at most this far out when governance sets it. */
export const FREEZE_POWER_LIFETIME_SECS = 365n * 24n * 60n * 60n;
/** The local chain's queue delay when the config gives none: one UTC day, the outflow window. */
const LOCAL_EXIT_QUEUE_DELAY_SECS = 24n * 60n * 60n;

export interface OutflowLimit {
  /** Net outflow per UTC day that pays at once, raw token units. */
  readonly instant: bigint;
  /** Net outflow per UTC day in all; the part above `instant` waits the queue delay. */
  readonly daily: bigint;
}

export interface GuardSettings {
  /** The most one entry may bring in, per capped asset, raw token units. */
  readonly depositCaps: ReadonlyMap<string, bigint>;
  readonly outflowLimits: ReadonlyMap<string, OutflowLimit>;
  readonly exitQueueDelay: bigint;
  /** The 2-of-3 Safe granted FREEZER_ROLE through the opening batch; null leaves the Safe freeze unassigned. */
  readonly freezeSafe: string | null;
  /** Where the published freeze triggers live, recorded verbatim (a URL and its digest). */
  readonly freezeTriggers: string | null;
  /** Seconds from the deploy to the freeze power's sunset. */
  readonly freezeSunsetSecs: bigint | null;
  /** Merkle root of the two-share one-time freeze secrets; null leaves the secret path unset. */
  readonly freezeKeyRoot: string | null;
}

function rawUnitsMap(
  name: DeployInput,
  read: InputReader,
): Map<string, string> {
  const raw = (read(name) ?? "").trim();
  const out = new Map<string, string>();
  if (raw === "") return out;
  let doc: unknown;
  try {
    doc = JSON.parse(raw);
  } catch {
    throw new Error(
      `${name} must be a JSON object { "<token>": "<value>" }, got ${raw}.`,
    );
  }
  if (typeof doc !== "object" || doc === null || Array.isArray(doc)) {
    throw new Error(
      `${name} must be a JSON object { "<token>": "<value>" }, got ${raw}.`,
    );
  }
  for (const [token, value] of Object.entries(doc)) {
    if (
      !ethers.isAddress(token) ||
      ethers.getAddress(token) === ethers.ZeroAddress
    ) {
      throw new Error(`${name} key ${token} is not a token address.`);
    }
    if (typeof value !== "string") {
      throw new Error(`${name}.${token} must be a string.`);
    }
    const address = ethers.getAddress(token);
    if (out.has(address)) throw new Error(`${name} lists ${address} twice.`);
    out.set(address, value);
  }
  return out;
}

function rawAmount(label: string, text: string): bigint {
  if (!/^[0-9]+$/.test(text)) {
    throw new Error(
      `${label}=${text} must be a decimal string of raw token units.`,
    );
  }
  const value = BigInt(text);
  if (value > UINT128_MAX) throw new Error(`${label}=${text} exceeds uint128.`);
  return value;
}

function optionalSeconds(name: DeployInput, read: InputReader): bigint | null {
  const raw = (read(name) ?? "").trim();
  if (raw === "") return null;
  if (!/^[0-9]+$/.test(raw)) {
    throw new Error(`${name}=${raw} must be a whole number of seconds.`);
  }
  return BigInt(raw);
}

/**
 * Reads and checks every guard input against the entry caps and the Timelock delay. Off the local chain each listed
 * asset needs its per-deposit cap and its outflow limit, and the freeze needs its Safe, its published triggers and its
 * sunset; on the local chain an unset guard falls back to the contract floors (outflow) or stays unassigned (freeze).
 */
export function guardInputs(
  local: boolean,
  entry: EntryPolicyInputs,
  timelockMinDelay: bigint,
  read: InputReader = envReader,
): GuardSettings {
  const depositCaps = new Map<string, bigint>();
  for (const [asset, text] of rawUnitsMap("GUARD_PER_DEPOSIT_CAPS", read)) {
    const label = `GUARD_PER_DEPOSIT_CAPS.${asset}`;
    const cap = rawAmount(label, text);
    const poolCap = entry.caps.get(asset);
    if (poolCap === undefined) {
      throw new Error(`${label} names an asset ENTRY_CAPS does not list.`);
    }
    if (cap === 0n) {
      throw new Error(`${label}=0 would refuse every deposit of the asset.`);
    }
    if (poolCap !== 0n && cap > poolCap) {
      throw new Error(
        `${label}=${cap} is above the asset's pool cap ${poolCap}.`,
      );
    }
    depositCaps.set(asset, cap);
  }
  const outflowLimits = new Map<string, OutflowLimit>();
  for (const [asset, text] of rawUnitsMap("GUARD_OUTFLOW_LIMITS", read)) {
    const label = `GUARD_OUTFLOW_LIMITS.${asset}`;
    const parts = text.split(",");
    if (parts.length !== 2) {
      throw new Error(
        `${label}=${text} must read "<instant budget>,<daily limit>" in raw token units.`,
      );
    }
    const instant = rawAmount(`${label} instant budget`, parts[0].trim());
    const daily = rawAmount(`${label} daily limit`, parts[1].trim());
    if (instant > daily) {
      throw new Error(
        `${label}: the instant budget ${instant} is above the daily limit ${daily}.`,
      );
    }
    outflowLimits.set(asset, { instant, daily });
  }
  if (!local) {
    for (const asset of entry.caps.keys()) {
      if (!depositCaps.has(asset)) {
        throw new Error(
          `GUARD_PER_DEPOSIT_CAPS has no per-deposit cap for ${asset}; every listed asset needs one.`,
        );
      }
      if (!outflowLimits.has(asset)) {
        throw new Error(
          `GUARD_OUTFLOW_LIMITS has no limit for ${asset}; every listed asset needs one.`,
        );
      }
    }
  }
  const delay = optionalSeconds("GUARD_EXIT_QUEUE_DELAY_SECS", read);
  if (delay === null && !local) {
    throw new Error(
      "GUARD_EXIT_QUEUE_DELAY_SECS is required off the local chain.",
    );
  }
  const exitQueueDelay = delay ?? LOCAL_EXIT_QUEUE_DELAY_SECS;
  if (exitQueueDelay === 0n || exitQueueDelay > EXIT_QUEUE_MAX_DELAY_SECS) {
    throw new Error(
      `GUARD_EXIT_QUEUE_DELAY_SECS=${exitQueueDelay} must be positive and at most ${EXIT_QUEUE_MAX_DELAY_SECS} (72 h).`,
    );
  }
  const freezeSafe = optionalAddress("GUARD_FREEZE_SAFE", read);
  const triggers = (read("GUARD_FREEZE_TRIGGERS") ?? "").trim();
  const freezeTriggers = triggers === "" ? null : triggers;
  const freezeSunsetSecs = optionalSeconds("GUARD_FREEZE_SUNSET_SECS", read);
  const rootText = (read("GUARD_FREEZE_KEY_ROOT") ?? "").trim();
  if (rootText !== "" && !/^0x[0-9a-fA-F]{64}$/.test(rootText)) {
    throw new Error(
      `GUARD_FREEZE_KEY_ROOT=${rootText} must be a 32-byte hex word.`,
    );
  }
  const freezeKeyRoot =
    rootText === "" || BigInt(rootText) === 0n ? null : rootText.toLowerCase();
  const freezeOn = freezeSafe !== null || freezeKeyRoot !== null;
  if (!local && freezeSafe === null) {
    throw new Error(
      "GUARD_FREEZE_SAFE is required off the local chain: the 2-of-3 Safe that holds the freeze.",
    );
  }
  if (freezeOn && freezeSunsetSecs === null) {
    throw new Error(
      "GUARD_FREEZE_SUNSET_SECS is required with a freeze holder: the freeze power ends on a set date.",
    );
  }
  if (!freezeOn && (freezeSunsetSecs !== null || freezeTriggers !== null)) {
    throw new Error(
      "GUARD_FREEZE_SUNSET_SECS and GUARD_FREEZE_TRIGGERS need GUARD_FREEZE_SAFE or GUARD_FREEZE_KEY_ROOT.",
    );
  }
  if (freezeOn && !local && freezeTriggers === null) {
    throw new Error(
      "GUARD_FREEZE_TRIGGERS is required off the local chain: where the published triggers live.",
    );
  }
  if (
    freezeSunsetSecs !== null &&
    (freezeSunsetSecs <= timelockMinDelay ||
      freezeSunsetSecs > FREEZE_POWER_LIFETIME_SECS)
  ) {
    throw new Error(
      `GUARD_FREEZE_SUNSET_SECS=${freezeSunsetSecs} must be above the Timelock delay ${timelockMinDelay} and at most ` +
        `${FREEZE_POWER_LIFETIME_SECS} (365 days).`,
    );
  }
  return {
    depositCaps,
    outflowLimits,
    exitQueueDelay,
    freezeSafe,
    freezeTriggers,
    freezeSunsetSecs,
    freezeKeyRoot,
  };
}

/**
 * The opening batch's guard calls, in order: the entry listings and caps, the exit queue and the outflow limits, then
 * the freeze holder, its sunset and its secret root. Each is a governance call, public for the Timelock delay.
 */
export function guardCalls(args: {
  readonly entry: EntryPolicyInputs;
  readonly guards: GuardSettings;
  readonly entryPolicy: string | null;
  readonly pool: string;
  readonly exitQueue: string;
  readonly freezeSunsetAt: bigint | null;
}): GovernanceCall[] {
  const { entry, guards, entryPolicy, pool, exitQueue } = args;
  const policy = AssetEntryPolicy__factory.createInterface();
  const poolGuardsIface = IPoolGuards__factory.createInterface();
  const calls: GovernanceCall[] = [];
  if (entryPolicy !== null) {
    for (const [asset, poolCap] of entry.caps) {
      if (entry.mode === "allowlist") {
        calls.push({
          label: `list ${asset}`,
          target: entryPolicy,
          value: "0",
          data: policy.encodeFunctionData("allowAsset", [asset]),
        });
      }
      if (poolCap === 0n) continue;
      const depositCap = guards.depositCaps.get(asset) ?? poolCap;
      calls.push({
        label: `cap ${asset} at ${depositCap} per deposit and ${poolCap} in the pool, raw units`,
        target: entryPolicy,
        value: "0",
        data: policy.encodeFunctionData("setCaps", [
          asset,
          depositCap,
          poolCap,
        ]),
      });
    }
  }
  calls.push({
    label: `bind the exit queue ${exitQueue}`,
    target: pool,
    value: "0",
    data: poolGuardsIface.encodeFunctionData("setExitQueue", [exitQueue]),
  });
  for (const [asset, limit] of guards.outflowLimits) {
    calls.push({
      label: `limit ${asset} outflow to ${limit.instant} at once and ${limit.daily} a day, raw units`,
      target: pool,
      value: "0",
      data: poolGuardsIface.encodeFunctionData("setOutflowLimits", [
        asset,
        limit.instant,
        limit.daily,
      ]),
    });
  }
  if (guards.freezeSafe !== null) {
    calls.push({
      label: `grant the freeze to ${guards.freezeSafe}`,
      target: pool,
      value: "0",
      data: DarkPool__factory.createInterface().encodeFunctionData(
        "grantRole",
        [FREEZER_ROLE, guards.freezeSafe],
      ),
    });
  }
  if (args.freezeSunsetAt !== null) {
    calls.push({
      label: `end the freeze power at ${args.freezeSunsetAt}`,
      target: pool,
      value: "0",
      data: poolGuardsIface.encodeFunctionData("setFreezeSunset", [
        args.freezeSunsetAt,
      ]),
    });
  }
  if (guards.freezeKeyRoot !== null) {
    calls.push({
      label: "set the root of the one-time freeze secrets",
      target: pool,
      value: "0",
      data: poolGuardsIface.encodeFunctionData("setFreezeKeyRoot", [
        guards.freezeKeyRoot,
      ]),
    });
  }
  return calls;
}

/** Whether the hardhat network config carries signing accounts (keys, a mnemonic or the node's own). */
function networkHasAccounts(): boolean {
  const accounts = (network.config as { accounts?: unknown }).accounts;
  return !(Array.isArray(accounts) && accounts.length === 0);
}

/**
 * The whole deployment, exported so it can be driven in-process by a test against the same chain the
 * test asserts on. Running it in a child process gives the child its own ephemeral chain, and the
 * addresses it reports then resolve to nothing.
 */
export async function deploy(
  options: DeployOptions = {},
): Promise<DeployResult> {
  const config = loadDeployConfig(network.name);
  const read = configReader(config);
  const chainId = (await ethers.provider.getNetwork()).chainId;
  const target = resolveDeployTarget({
    chainId,
    configChainId: config.chainId,
    networkName: network.name,
    networkHasAccounts: networkHasAccounts(),
    env: process.env,
  });
  const deployer: Signer = target.local
    ? (await ethers.getSigners())[0]
    : await runTimeSigner(target, ethers.provider);
  const deployerAddress = await deployer.getAddress();
  const balance = await ethers.provider.getBalance(deployerAddress);

  const isLocal =
    target.local &&
    (network.name === "hardhat" || network.name === "localhost");
  const forced = launchRulesForced();
  // The launch refusals keyed on the network name (an EOA Safe, a missing staking token or fee asset, the local
  // compliance fixture, a missing circuit artifact or storage manifest) are lifted only on an unforced local run.
  // The redeploy guard, explorer verification and backup notice concern a persistent chain and stay on isLocal.
  const relaxLocalRules = isLocal && !forced;
  const rulesChainId = launchRulesChainId(chainId, await forkedChainId());
  const gas = gasLimits(target.local, read);
  const ov = (label: string): { gasLimit?: bigint } => txOverrides(gas, label);

  const { timelockMinDelay, adminTransferDelay } = governanceDelays(
    rulesChainId,
    read,
  );
  const ksRootWindow = keystoreRootWindow(read);
  const govSafe = requireSafeAddress("GOV_SAFE", read);
  const guardianSafe = requireSafeAddress("GUARDIAN_SAFE", read);
  const councilSafe = requireSafeAddress("SECURITY_COUNCIL_SAFE", read);
  const noxStack = noxStackEnabled(target.local, read);
  const stakingToken = noxStack ? optionalAddress("STAKING_TOKEN", read) : null;
  const swapRouter = optionalAddress("SWAP_ROUTER", read);
  const explicitFeeAssets = noxStack
    ? configuredFeeAssets(relaxLocalRules, read)
    : null;
  const compliance = await resolveComplianceKey(
    rulesChainId,
    relaxLocalRules,
    read,
  );
  const { threshold: committeeThreshold, committeeSize } = committeeShape(
    compliance,
    read,
  );
  await verifyComplianceCeremony(compliance, chainId);
  const kageEnabled = kageModuleEnabled(rulesChainId, read);
  const entryPolicy = entryPolicyInputs(target.local, read);
  const guards = guardInputs(target.local, entryPolicy, timelockMinDelay, read);
  const table = loadCircuitTable(CONTRACTS_ROOT);
  // One address holding both roles collapses the separation the wiring assertions exist to enforce, and
  // every one of them would still pass.
  if (govSafe === guardianSafe) {
    throw new Error(
      `GOV_SAFE and GUARDIAN_SAFE are the same address (${govSafe}); the pauser must not also hold the veto.`,
    );
  }
  assertCouncilSeparate(govSafe, guardianSafe, councilSafe);
  // The freeze is refused at use to any holder of a pause role, so a freeze Safe that is also a pause Safe could
  // never freeze; and a freeze held by the governor would skip the 2-of-3 the published terms name.
  if (
    guards.freezeSafe !== null &&
    [govSafe, guardianSafe, councilSafe].includes(guards.freezeSafe)
  ) {
    throw new Error(
      `GUARD_FREEZE_SAFE ${guards.freezeSafe} is also a governance, guardian or council Safe; give the freeze its own Safe.`,
    );
  }

  console.log("Howl pool governed deployment");
  console.log(`  Network:       ${network.name} (chainId: ${chainId})`);
  console.log(`  Config:        ${config.file}`);
  if (forced) {
    console.log(
      `  FORCE_LAUNCH_RULES=1: launch-chain rules enforced, evaluated for chain id ${rulesChainId}`,
    );
  }
  console.log(
    `  Deployer:      ${deployerAddress} (${target.signer.kind === "local-account" ? "local development account" : `run-time signer, ${target.signer.kind}`})`,
  );
  console.log(`  Balance:       ${ethers.formatEther(balance)} ETH`);
  console.log(`  Gov Safe:      ${govSafe}`);
  console.log(`  Guardian Safe: ${guardianSafe}`);
  console.log(`  Security council Safe: ${councilSafe}`);
  console.log(`  Timelock min delay:    ${timelockMinDelay}s`);
  console.log(`  Admin transfer delay:  ${adminTransferDelay}s`);
  console.log(`  Keystore root window:  ${ksRootWindow}s`);
  if (
    timelockMinDelay < MIN_GOVERNANCE_DELAY ||
    adminTransferDelay < MIN_GOVERNANCE_DELAY
  ) {
    console.log(
      `  WARNING: governance delay below the ${MIN_GOVERNANCE_DELAY}s stage-0 exit window; queued ` +
        "actions get no review window.",
    );
  }
  const safeOwnerships: SafeControls[] = [];
  for (const [label, addr] of [
    ["GOV_SAFE", govSafe],
    ["GUARDIAN_SAFE", guardianSafe],
    ["SECURITY_COUNCIL_SAFE", councilSafe],
    ...(guards.freezeSafe === null
      ? []
      : ([["GUARD_FREEZE_SAFE", guards.freezeSafe]] as const)),
  ] as const) {
    const code = await ethers.provider.getCode(addr);
    if (code !== "0x") {
      const safe = await readSafe(label, addr, code);
      const official = assertSafeSingleton(rulesChainId, safe);
      if (official !== null) {
        console.log(
          `  ${label}: ${official.proxy} over singleton ${official.singleton}`,
        );
      }
      const problems = assertSafeControls(rulesChainId, safe);
      if (problems.length > 0) {
        console.log(
          `  WARNING: ${label} ${addr} ${problems.join("; ")}; accepted only on test chain ${chainId}.`,
        );
      }
      safeOwnerships.push(safe);
    } else {
      // An EOA here is not a weaker Safe, it is no Safe at all. GOV_SAFE inherits PROPOSER, EXECUTOR
      // and CANCELLER, so a single key would own governance outright, and every wiring assertion still
      // passes because they only check that the deployer holds nothing.
      if (!relaxLocalRules) {
        throw new Error(
          `${label} ${addr} has no code on network ${network.name}; it must be a deployed Safe contract.`,
        );
      }
      console.log(
        `  WARNING: ${label} ${addr} has no code; accepted only on ${network.name}.`,
      );
    }
  }
  const safeByLabel = new Map(safeOwnerships.map((safe) => [safe.label, safe]));
  const govOwnership = safeByLabel.get("GOV_SAFE");
  const guardianOwnership = safeByLabel.get("GUARDIAN_SAFE");
  const councilOwnership = safeByLabel.get("SECURITY_COUNCIL_SAFE");
  if (guardianOwnership !== undefined && councilOwnership !== undefined) {
    if (
      !assertPauseSignerSplit(rulesChainId, councilOwnership, guardianOwnership)
    ) {
      console.log(
        `  WARNING: SECURITY_COUNCIL_SAFE (hard pauser, exit suspension) needs no more signatures than ` +
          `GUARDIAN_SAFE (pauser); accepted only on test chain ${chainId}.`,
      );
    }
  } else {
    console.log(
      "  WARNING: council signer split not checked; GUARDIAN_SAFE and SECURITY_COUNCIL_SAFE must both be " +
        "deployed contracts to read thresholds.",
    );
  }
  let disjoint = true;
  for (const [first, second] of [
    [govOwnership, guardianOwnership],
    [councilOwnership, guardianOwnership],
    [govOwnership, councilOwnership],
  ] as const) {
    if (first === undefined || second === undefined) {
      disjoint = false;
      continue;
    }
    const shared = assertSafeOwnersDisjoint(rulesChainId, first, second);
    if (shared.length > 0) {
      disjoint = false;
      console.log(
        `  WARNING: ${second.label} shares owner(s) ${shared.join(", ")} with ${first.label}; accepted only on ` +
          `test chain ${chainId}.`,
      );
    }
  }
  const nested = assertNoSafeOwnsAnother(
    rulesChainId,
    safeOwnerships,
    new Map([
      ["GOV_SAFE", govSafe],
      ["GUARDIAN_SAFE", guardianSafe],
      ["SECURITY_COUNCIL_SAFE", councilSafe],
      ...(guards.freezeSafe === null
        ? []
        : ([["GUARD_FREEZE_SAFE", guards.freezeSafe]] as const)),
    ]),
  );
  if (nested.length > 0) {
    disjoint = false;
    console.log(
      `  WARNING: ${nested.join("; ")}; accepted only on test chain ${chainId}.`,
    );
  }
  if (
    disjoint &&
    govOwnership !== undefined &&
    guardianOwnership !== undefined &&
    councilOwnership !== undefined
  ) {
    console.log(
      `  Safe owners disjoint: Gov ${govOwnership.threshold}-of-${govOwnership.owners.length}, Guardian ` +
        `${guardianOwnership.threshold}-of-${guardianOwnership.owners.length}, Security council ` +
        `${councilOwnership.threshold}-of-${councilOwnership.owners.length}`,
    );
  } else if (guardianOwnership === undefined || safeOwnerships.length < 3) {
    console.log(
      "  WARNING: Safe owner disjointness not fully checked; every Safe must be a deployed contract to read owners.",
    );
  }
  if (noxStack && stakingToken === null && !relaxLocalRules) {
    // MockERC20 has an unpermissioned public mint, and NoxRegistry writes the staking token only in
    // initialize with no setter, so falling back to it off local permanently binds stake economics to a
    // token anyone can print. Fail closed rather than deploy one.
    throw new Error(
      `STAKING_TOKEN is required with NOX_STACK=on on network ${network.name}: the MockERC20 fallback has an ` +
        "open mint and NoxRegistry cannot be repointed after initialize.",
    );
  }
  const dependencies = [
    ...(stakingToken === null
      ? []
      : ([["STAKING_TOKEN", stakingToken]] as const)),
    ...(swapRouter === null ? [] : ([["SWAP_ROUTER", swapRouter]] as const)),
    ...(explicitFeeAssets ?? []).map(
      (asset) => ["FEE_ASSETS entry", asset] as const,
    ),
    ...[...entryPolicy.caps.keys()].map(
      (asset) => ["ENTRY_CAPS asset", asset] as const,
    ),
  ];
  for (const [label, address] of dependencies) {
    if ((await ethers.provider.getCode(address)) === "0x") {
      throw new Error(
        `${label} ${address} has no deployed code on network ${network.name}.`,
      );
    }
  }
  const stakingDecimals =
    stakingToken === null
      ? DEV_STAKING_TOKEN_DECIMALS
      : await tokenDecimals("STAKING_TOKEN", stakingToken);
  if (stakingToken !== null) {
    assertStakingToken(rulesChainId, stakingToken, stakingDecimals);
    if (explicitFeeAssets !== null) {
      assertFeeAssets(rulesChainId, explicitFeeAssets, stakingToken);
    }
  }
  const noxStake = noxStack
    ? stakeAmounts(rulesChainId, stakingDecimals, "", read)
    : null;
  let kageParams: {
    token: string | null;
    decimals: bigint;
    minStake: bigint;
    minStakeFloor: bigint;
    exitDelay: bigint;
    preflightFile: string | null;
  } | null = null;
  if (kageEnabled) {
    const kageToken = optionalAddress("KAGE_STAKING_TOKEN", read);
    if (kageToken === null && !relaxLocalRules) {
      throw new Error(
        `KAGE_STAKING_TOKEN is required with KAGE_MODULE=on on network ${network.name}; it is written once in ` +
          "KageRegistry.initialize.",
      );
    }
    if (
      kageToken !== null &&
      (await ethers.provider.getCode(kageToken)) === "0x"
    ) {
      throw new Error(
        `KAGE_STAKING_TOKEN ${kageToken} has no deployed code on network ${network.name}.`,
      );
    }
    const decimals =
      kageToken === null
        ? stakingDecimals
        : await tokenDecimals("KAGE_STAKING_TOKEN", kageToken);
    assertStakingToken(rulesChainId, kageToken ?? ethers.ZeroAddress, decimals);
    const preflightFile = (read("KAGE_PREFLIGHT_FILE") ?? "").trim();
    kageParams = {
      token: kageToken,
      decimals,
      ...stakeAmounts(rulesChainId, decimals, "KAGE_", read),
      exitDelay: kageExitDelay(read),
      preflightFile: preflightFile === "" ? null : preflightFile,
    };
  }
  if (noxStake !== null) {
    console.log(
      `  Nox stack: on; staking token decimals ${stakingDecimals}, min stake ` +
        `${ethers.formatUnits(noxStake.minStake, stakingDecimals)}, floor ` +
        `${ethers.formatUnits(noxStake.minStakeFloor, stakingDecimals)}`,
    );
  } else {
    console.log("  Nox stack: off");
  }
  console.log(`  Kage module: ${kageEnabled ? "on" : "off"}`);
  console.log(
    `  Entry policy: ${entryPolicy.mode}${entryPolicy.caps.size > 0 ? ` (${entryPolicy.caps.size} asset(s) capped)` : ""}`,
  );
  console.log(
    `  Circuit table (${CIRCUIT_IDS_SOURCE}): ${table.slots
      .map(
        (s) =>
          `${s.circuitId} ${s.constant}${s.verifier === null ? " held shut" : ""}`,
      )
      .join(", ")}`,
  );
  console.log();

  const startBlock = await ethers.provider.getBlockNumber();
  const startTime = new Date().toISOString();

  const baseName = deploymentBaseName(network.name);
  const deployDir =
    process.env.DEPLOYMENTS_DIR ?? path.join(__dirname, "../deployments");
  fs.mkdirSync(deployDir, { recursive: true });
  const deployFile = path.join(deployDir, `${baseName}.json`);
  const latestFile = path.join(deployDir, `${network.name}-latest.json`);
  assertNoPriorDeployment(latestFile, isLocal);
  const ceremonyFile =
    compliance.ceremony === null
      ? null
      : path.join(deployDir, `${baseName}.compliance-ceremony.json`);
  // writeRecord creates this run's record exclusively on its first call and refreshes the same file after.
  let recordCreated = false;
  for (const file of [
    deployFile,
    ...(ceremonyFile === null ? [] : [ceremonyFile]),
  ]) {
    if (fs.existsSync(file)) {
      throw new Error(
        `${file} already exists before any transaction; refusing to overwrite another deployment's file.`,
      );
    }
  }

  console.log(`Step 0: ${COMPLIANCE_SOURCE_LABELS[compliance.source]}.`);

  // The public transcript travels with the record, so the backup alone shows how the pool's key was made.
  if (compliance.ceremony !== null && ceremonyFile !== null) {
    writeNewFile(ceremonyFile, compliance.ceremony.serialized);
    console.log(
      `  Ceremony transcript (sha256 ${compliance.ceremony.sha256}, t=${committeeThreshold}, n=${committeeSize}) copied to ${ceremonyFile}`,
    );
  }
  console.log(`  Compliance PK: (${compliance.pk[0]}, ${compliance.pk[1]})`);
  console.log();

  const liveSlots = table.slots.filter(
    (s): s is CircuitSlot & { verifier: VerifierArtifact } =>
      s.verifier !== null,
  );
  const deployedVerifiers: VerifierArtifact[] = [
    ...liveSlots.map((s) => s.verifier),
    KEYSTORE_REGISTER_VERIFIER,
    KEYSTORE_ROTATE_VERIFIER,
    ...(kageEnabled ? [KAGE_VERIFIER] : []),
  ];
  const keyVerifierSlot = complianceKeySlot(table);
  const keyVerifierSpec = keyVerifierSlot.verifier;
  // Everything below reads the filesystem and can throw, so it runs BEFORE the first transaction. Doing
  // it at record-build time put a throw after the renounce, where an abort leaves live governed
  // contracts and no deployment record at all.
  requireTestKeysAllowed(chainId);
  const circuitKeys = loadCircuitKeys(CONTRACTS_ROOT);
  const circuitHashes: Record<string, string> = {};
  const vkHashes: Record<string, string> = {};
  const honestProofs = new Map<Deployable, HonestProof>();
  for (const spec of deployedVerifiers) {
    const key = requireVerifierKey(CONTRACTS_ROOT, spec, circuitKeys);
    circuitHashes[spec.circuit] = constraintSystemHash(
      key.r1cs,
      !relaxLocalRules,
    );
    vkHashes[spec.name] = key.vkHash;
    honestProofs.set(spec, loadHonestProof(CONTRACTS_ROOT, spec.circuit, key));
  }
  let kagePreflight: PairPreflight | null = null;
  console.log(
    `  Constraint systems and key hashes read: ${Object.keys(circuitHashes).length} circuits, ` +
      `${Object.keys(vkHashes).length} verifiers, each the one the key manifest names.`,
  );
  const keyProof = await proveComplianceKey({
    x: compliance.pk[0],
    y: compliance.pk[1],
  });
  console.log("  Compliance key proved to be a point of prime order.");
  console.log();

  const factory = (name: string) => ethers.getContractFactory(name, deployer);
  const deployed = async (
    label: string,
    name: string,
    args: readonly unknown[] = [],
  ): Promise<BaseContract> => {
    const contract = await (await factory(name)).deploy(...args, ov(label));
    await contract.waitForDeployment();
    return contract;
  };
  const sent = async (
    label: string,
    send: (overrides: {
      gasLimit?: bigint;
    }) => Promise<{ wait(): Promise<unknown> }>,
  ): Promise<void> => {
    await (await send(ov(label))).wait();
  };

  console.log("Step 1: Poseidon2 and the DarkPool libraries...");
  const poseidon2Addr = await (
    await deployed("Poseidon2", "Poseidon2")
  ).getAddress();
  const darkPoolLibraries = await deployDarkPoolLibraries(
    poseidon2Addr,
    deployer,
    ov("DarkPoolAdmin"),
    ov("OutflowLedger"),
  );
  console.log(`  Poseidon2: ${poseidon2Addr}`);
  console.log(`  DarkPoolAdmin: ${darkPoolLibraries.DarkPoolAdmin}`);
  console.log(`  DarkPoolModules: ${darkPoolLibraries.DarkPoolModules}`);
  console.log(`  OutflowLedger: ${darkPoolLibraries.OutflowLedger}`);
  // A library linked to the wrong hash library (DarkPoolAdmin -> Poseidon2) would record leaves or a genesis root
  // no proof can open, so each one's code is checked against its compiled artifact before the
  // pool links it.
  const libraryProblems: string[] = [];
  for (const [name, source] of Object.entries(DARK_POOL_LIBRARIES)) {
    const artifact = await artifacts.readArtifact(`${source}:${name}`);
    libraryProblems.push(
      ...libraryCodeProblems(
        name as DarkPoolLibraryName,
        await ethers.provider.getCode(
          darkPoolLibraries[name as DarkPoolLibraryName],
        ),
        artifact.deployedBytecode,
        artifact.deployedLinkReferences,
        darkPoolLibraries,
      ),
    );
  }
  if (libraryProblems.length > 0) {
    throw new Error(
      `DarkPool libraries do not run the compiled code linked as deployed: ${libraryProblems.join("; ")}`,
    );
  }
  console.log(
    `  [ok] ${Object.keys(DARK_POOL_LIBRARIES).join(", ")} run their compiled code, linked as deployed`,
  );
  console.log();

  console.log("Step 2: Verifiers...");
  const verifierAddresses = new Map<Deployable, string>();
  for (const spec of [...deployedVerifiers, REVERTING_VERIFIER]) {
    const verifier = await (
      await ethers.getContractFactory(
        `${spec.source}:${spec.contract}`,
        deployer,
      )
    ).deploy(ov(spec.name));
    await verifier.waitForDeployment();
    const address = await verifier.getAddress();
    verifierAddresses.set(spec, address);
    console.log(`    ${spec.name}: ${address}`);
  }
  const addressOf = (spec: Deployable): string => {
    const address = verifierAddresses.get(spec);
    if (address === undefined) {
      throw new Error(`${spec.name} was not deployed in this run.`);
    }
    return address;
  };
  const revertingVerifierAddr = addressOf(REVERTING_VERIFIER);
  for (const [spec, honest] of honestProofs) {
    await requireVerifierAnswers(
      spec.name,
      addressOf(spec),
      ethers.provider,
      honest,
    );
  }
  await requireVerifierAnswers(
    keyVerifierSpec.name,
    addressOf(keyVerifierSpec),
    ethers.provider,
    {
      proof: ethers.hexlify(keyProof.proof),
      publicInputs: keyProof.publicInputs,
    },
  );
  console.log(
    `  [ok] each of the ${honestProofs.size} deployed verifiers accepts an honest proof of its key and refuses it for ` +
      "every changed word",
  );
  console.log();

  console.log(
    `Step 3: Keystore and its seeded successor (root window ${ksRootWindow}s)...`,
  );
  const keystore = await deployed("Keystore", "Keystore", [
    addressOf(KEYSTORE_REGISTER_VERIFIER),
    addressOf(KEYSTORE_ROTATE_VERIFIER),
    ksRootWindow,
  ]);
  const keystoreAddr = await keystore.getAddress();
  // The successor starts from the root the live keystore holds now, so the standby the council may fail over to
  // already carries every account the live keystore holds at this point (none yet on a fresh pool).
  const seedRoot = String(await keystore.getFunction("currentRoot")());
  const successor = await deployed("SeededKeystore", "SeededKeystore", [
    addressOf(KEYSTORE_REGISTER_VERIFIER),
    addressOf(KEYSTORE_ROTATE_VERIFIER),
    ksRootWindow,
    keystoreAddr,
    seedRoot,
  ]);
  const successorAddr = await successor.getAddress();
  console.log(`  Keystore: ${keystoreAddr}`);
  console.log(
    `  SeededKeystore (standby): ${successorAddr}, seed root ${seedRoot}`,
  );
  console.log();

  console.log(`Step 4: TimelockController (min delay ${timelockMinDelay}s)...`);
  const timelock = await deployed("TimelockController", "TimelockController", [
    timelockMinDelay,
    [govSafe],
    [govSafe],
    deployerAddress,
  ]);
  const timelockAddr = await timelock.getAddress();
  // The scan floor for the CANCELLER holder-set check. The timelock is deployed here, so this block is
  // at or below its first RoleGranted event and the scan is complete by construction.
  const timelockReceipt = await timelock.deploymentTransaction()?.wait();
  const timelockDeployBlock = timelockReceipt?.blockNumber ?? startBlock;
  console.log(`  TimelockController: ${timelockAddr}`);
  console.log();

  console.log("Step 4a: VerifierRegistry...");
  // The genesis is the circuit table's live slots; every other circuit id (each rule id) starts held shut.
  const registryGenesis = liveSlots.map((slot) => ({
    verifier: addressOf(slot.verifier),
    circuitId: slot.circuitId,
    statementVersion: 1,
    proofSystem: GROTH16_PROOF_SYSTEM,
    keyHash: vkHashes[slot.verifier.name],
    kindMask: 0,
  }));
  const verifierRegistry = await deployed(
    "VerifierRegistry",
    "VerifierRegistry",
    [
      timelockAddr,
      timelockMinDelay,
      guardianSafe,
      councilSafe,
      revertingVerifierAddr,
      registryGenesis,
    ],
  );
  const verifierRegistryAddr = await verifierRegistry.getAddress();
  const registryRead = (fn: string, ...args: unknown[]): Promise<unknown> =>
    verifierRegistry.getFunction(fn)(...args);
  // The table was read from source text; the compiled registry answers from the same constants.
  const tableProblems: string[] = [];
  if (
    BigInt(String(await registryRead("CIRCUIT_COUNT"))) !==
    BigInt(table.circuitCount)
  ) {
    tableProblems.push(
      `CIRCUIT_COUNT is ${String(await registryRead("CIRCUIT_COUNT"))}, table ${table.circuitCount}`,
    );
  }
  for (let c = 0; c < table.circuitCount; c++) {
    const slot = table.slots.find((s) => s.circuitId === c);
    const length = await registryStatementLength(verifierRegistry, c);
    const exit = Boolean(await registryRead("isExitCircuit", c));
    const tableExit = ((table.exitMask >> BigInt(c)) & 1n) === 1n;
    if (length !== (slot?.statementLength ?? 0) || exit !== tableExit) {
      tableProblems.push(
        `id ${c}: registry length ${length} exit ${exit}, table length ${slot?.statementLength ?? 0} exit ` +
          `${tableExit}`,
      );
    }
  }
  if (tableProblems.length > 0) {
    throw new Error(
      `the circuit table read from ${CIRCUIT_IDS_SOURCE} differs from the compiled registry: ${tableProblems.join("; ")}`,
    );
  }
  console.log(
    `  VerifierRegistry: ${verifierRegistryAddr} (governor Timelock, delay floor ${timelockMinDelay}s, ` +
      `guardian ${guardianSafe}, security council ${councilSafe}, ${registryGenesis.length} live verifiers)`,
  );
  console.log(
    `  [ok] circuit table matches the compiled registry for all ${table.circuitCount} ids`,
  );
  console.log();

  let nox: {
    stakingToken: string;
    registry: BaseContract;
    rewardPool: BaseContract;
    sandboxImplementation: string;
    entryPoint: BaseContract;
    feeAssets: string[];
    entryPointRole: string;
    poolAdminRole: string;
  } | null = null;
  // MockERC20 has an open mint, so it stands in for a staking token on an unforced local run only.
  const dev: { stakingToken: string | null } = { stakingToken: null };
  const devToken = async (): Promise<string> => {
    if (dev.stakingToken !== null) return dev.stakingToken;
    if (!relaxLocalRules) {
      throw new Error(
        `a staking token is required on network ${network.name}; the dev MockERC20 has an open mint.`,
      );
    }
    const token = await deployed("MockERC20", "MockERC20", [
      "Howl Dev Stake Token",
      "HOWL-STK",
      DEV_STAKING_TOKEN_DECIMALS,
    ]);
    dev.stakingToken = await token.getAddress();
    console.log(`  Deployed dev MockERC20 staking token: ${dev.stakingToken}`);
    return dev.stakingToken;
  };
  if (noxStake !== null) {
    console.log("Step 5: Nox registry and reward pool proxies...");
    const stakingTokenAddr = stakingToken ?? (await devToken());
    const noxRegistry = await upgrades.deployProxy(
      await factory("NoxRegistry"),
      [
        [
          adminTransferDelay,
          timelockAddr,
          stakingTokenAddr,
          noxStake.minStake,
          UNSTAKE_DELAY,
          noxStake.minStakeFloor,
          guardianSafe, // slasher
          timelockAddr, // configManager
          timelockAddr, // upgrader
        ],
      ],
      { kind: "uups", txOverrides: ov("NoxRegistry") },
    );
    await noxRegistry.waitForDeployment();
    const noxRegistryAddr = await noxRegistry.getAddress();
    const rewardPool = await upgrades.deployProxy(
      await factory("NoxRewardPool"),
      [
        [
          adminTransferDelay,
          timelockAddr,
          noxRegistryAddr,
          deployerAddress, // temporary admin for atomic EntryPoint and asset wiring
          guardianSafe, // distributor (governance can reassign)
          timelockAddr, // upgrader
        ],
      ],
      { kind: "uups", txOverrides: ov("NoxRewardPool") },
    );
    await rewardPool.waitForDeployment();
    const rewardPoolAddr = await rewardPool.getAddress();
    const sandbox = await deployed(
      "NoxExecutionSandbox",
      "NoxExecutionSandbox",
    );
    const sandboxAddr = await sandbox.getAddress();
    const entryPoint = await deployed("NoxEntryPoint", "NoxEntryPoint", [
      rewardPoolAddr,
      sandboxAddr,
    ]);
    const entryPointAddr = await entryPoint.getAddress();
    const feeAssets = explicitFeeAssets ?? [stakingTokenAddr];
    const call =
      (fn: string, ...args: unknown[]) =>
      (overrides: { gasLimit?: bigint }) =>
        rewardPool.getFunction(fn)(...args, overrides) as Promise<{
          wait(): Promise<unknown>;
        }>;
    for (const asset of feeAssets) {
      await sent(
        "NoxRewardPool.setAssetStatus",
        call("setAssetStatus", asset, true),
      );
      await sent("NoxRewardPool.classifyAsset", call("classifyAsset", asset));
    }
    const entryPointRole = String(
      await rewardPool.getFunction("ENTRYPOINT_ROLE")(),
    );
    const poolAdminRole = String(await rewardPool.getFunction("ADMIN_ROLE")());
    await sent(
      "NoxRewardPool.grantRole",
      call("grantRole", entryPointRole, entryPointAddr),
    );
    await sent(
      "NoxRewardPool.transferOperationalAdmin",
      call("transferOperationalAdmin", guardianSafe),
    );
    nox = {
      stakingToken: stakingTokenAddr,
      registry: noxRegistry,
      rewardPool,
      sandboxImplementation: sandboxAddr,
      entryPoint,
      feeAssets,
      entryPointRole,
      poolAdminRole,
    };
    console.log(`  NoxRegistry: ${noxRegistryAddr}`);
    console.log(`  NoxRewardPool: ${rewardPoolAddr}`);
    console.log(`  NoxExecutionSandbox implementation: ${sandboxAddr}`);
    console.log(`  NoxEntryPoint: ${entryPointAddr}`);
    console.log(`  Classified fee assets: ${feeAssets.join(", ")}`);
    console.log();
  }

  console.log("Step 6: DarkPool proxy (atomic)...");
  const DarkPoolFactory = await ethers.getContractFactory("DarkPool", {
    libraries: darkPoolLibraries,
    signer: deployer,
  });
  const initParams = darkPoolInitParams(DarkPoolFactory.interface, table, {
    verifierOf: (slot) => addressOf(slot.verifier),
    named: {
      keystore: keystoreAddr,
      compliancePkX: compliance.pk[0],
      compliancePkY: compliance.pk[1],
      initialAdminDelay: adminTransferDelay,
      initialAdmin: timelockAddr,
      pauser: guardianSafe,
      upgrader: timelockAddr,
      verifierRegistry: verifierRegistryAddr,
      hardPauser: councilSafe,
      complianceKeyProof: ethers.hexlify(keyProof.proof),
    },
  });
  const darkPool = await upgrades.deployProxy(DarkPoolFactory, [initParams], {
    kind: "uups",
    unsafeAllow: ["external-library-linking"],
    txOverrides: ov("DarkPool"),
  });
  await darkPool.waitForDeployment();
  const darkPoolAddr = await darkPool.getAddress();
  console.log(`  DarkPool: ${darkPoolAddr}`);
  // An implementation linked to any other address would delegatecall code nobody reviewed for this deployment.
  const linkProblems = darkPoolLinkProblems(
    await ethers.provider.getCode(await slot(darkPoolAddr, IMPL_SLOT)),
    (await artifacts.readArtifact("DarkPool")).deployedLinkReferences,
    darkPoolLibraries,
  );
  if (linkProblems.length > 0) {
    throw new Error(
      `DarkPool implementation does not link the libraries this run deployed: ${linkProblems.join("; ")}`,
    );
  }
  console.log(
    `  [ok] DarkPool implementation links exactly ${Object.keys(DARK_POOL_LIBRARIES).join(", ")} as deployed`,
  );
  await sent("VerifierRegistry.bindPool", (o) =>
    verifierRegistry.getFunction("bindPool")(darkPoolAddr, o),
  );
  console.log(`  VerifierRegistry bound to DarkPool`);
  console.log();

  console.log("Step 7: Pool companions...");
  const bundleExecutor = await deployed("BundleExecutor", "BundleExecutor", [
    darkPoolAddr,
  ]);
  const bundleExecutorAddr = await bundleExecutor.getAddress();
  const groupBoard = await deployed("GroupBoard", "GroupBoard");
  const groupBoardAddr = await groupBoard.getAddress();
  const complianceRegistry = await deployed(
    "ComplianceRegistry",
    "ComplianceRegistry",
    [timelockAddr, committeeThreshold, committeeSize],
  );
  const complianceRegistryAddr = await complianceRegistry.getAddress();
  let howlPaymentAdapterAddr: string | null = null;
  if (nox !== null) {
    const adapter = await deployed("HowlPaymentAdapter", "HowlPaymentAdapter", [
      darkPoolAddr,
      await nox.entryPoint.getAddress(),
    ]);
    howlPaymentAdapterAddr = await adapter.getAddress();
    console.log(`  HowlPaymentAdapter: ${howlPaymentAdapterAddr}`);
  }
  console.log(`  BundleExecutor: ${bundleExecutorAddr}`);
  console.log(`  GroupBoard: ${groupBoardAddr}`);
  console.log(
    `  ComplianceRegistry: ${complianceRegistryAddr} (t=${committeeThreshold}, n=${committeeSize}, admin=${timelockAddr})`,
  );
  console.log();

  let kage: {
    registry: string;
    settlement: string;
    verifier: string;
    stakingToken: string;
    params: NonNullable<typeof kageParams>;
    layout: ModuleLayout;
    registryContract: BaseContract;
    settlementContract: BaseContract;
  } | null = null;
  if (kageParams !== null) {
    console.log("Step 8: Kage settlement module...");
    const kageStakingToken =
      kageParams.token ?? nox?.stakingToken ?? (await devToken());
    const registryContract = await upgrades.deployProxy(
      await factory("KageRegistry"),
      [
        {
          initialAdminDelay: adminTransferDelay,
          initialAdmin: timelockAddr,
          stakingToken: kageStakingToken,
          minStake: kageParams.minStake,
          minStakeFloor: kageParams.minStakeFloor,
          exitDelay: kageParams.exitDelay,
          slasher: guardianSafe,
          configManager: timelockAddr,
          upgrader: timelockAddr,
        },
      ],
      {
        kind: "uups",
        initializer: "initialize",
        txOverrides: ov("KageRegistry"),
      },
    );
    await registryContract.waitForDeployment();
    const settlementContract = await deployed(
      "KageSettlement",
      "KageSettlement",
      [darkPoolAddr],
    );
    const settleId = BigInt(
      String(await settlementContract.getFunction("SETTLE_CIRCUIT_ID")()),
    );
    const tableSettleId = table.constants.get("CIRCUIT_SWAP_SETTLE");
    if (
      tableSettleId === undefined ||
      settleId !== tableSettleId ||
      settleId < BigInt(table.circuitCount)
    ) {
      throw new Error(
        `KageSettlement.SETTLE_CIRCUIT_ID ${settleId} is not CircuitIds CIRCUIT_SWAP_SETTLE ` +
          `(${tableSettleId ?? "absent"}) past CIRCUIT_COUNT ${table.circuitCount}.`,
      );
    }
    const layout = await kageModuleLayout(settlementContract);
    if (kageParams.preflightFile !== null) {
      kagePreflight = readPairPreflight(kageParams.preflightFile);
    }
    kage = {
      registry: await registryContract.getAddress(),
      settlement: await settlementContract.getAddress(),
      verifier: addressOf(KAGE_VERIFIER),
      stakingToken: kageStakingToken,
      params: kageParams,
      layout,
      registryContract,
      settlementContract,
    };
    console.log(
      `  KageRegistry: ${kage.registry} (solver directory, off the settle path)`,
    );
    console.log(`  KageSettlement: ${kage.settlement}`);
    console.log(
      `  Module layout from the module: ${layout.nullifierCount} nullifiers, ${layout.outputCount} outputs, ` +
        "settled as a pair of side proofs, both timestamp bounds open",
    );
    console.log();
  }

  let entryPolicyAddr: string | null = null;
  let entryPolicyContract: BaseContract | null = null;
  if (entryPolicy.mode !== "allowlist") {
    console.log(
      `ENTRY_POLICY=${entryPolicy.mode}: this pool completes one asset per adaptor action; ` +
        "an action that returns more than one needs ENTRY_POLICY=allowlist with each asset in ENTRY_CAPS.",
    );
  }
  if (entryPolicy.mode !== "off") {
    console.log(`Step 9: AssetEntryPolicy (${entryPolicy.mode})...`);
    entryPolicyContract = await deployed(
      "AssetEntryPolicy",
      "AssetEntryPolicy",
      [
        adminTransferDelay,
        timelockAddr,
        guardianSafe,
        entryPolicy.mode === "allowlist" ? 0 : 1,
      ],
    );
    entryPolicyAddr = await entryPolicyContract.getAddress();
    console.log(
      `  AssetEntryPolicy: ${entryPolicyAddr} (admin Timelock, guardian ${guardianSafe})`,
    );
    console.log();
  }

  console.log(
    `Step 10: ExitQueue (delay ${guards.exitQueueDelay}s, ownerless, bound to the pool)...`,
  );
  const exitQueueAddr = await (
    await deployed("ExitQueue", "ExitQueue", [
      darkPoolAddr,
      guards.exitQueueDelay,
    ])
  ).getAddress();
  console.log(`  ExitQueue: ${exitQueueAddr}`);
  let freezeSunsetAt: bigint | null = null;
  if (guards.freezeSunsetSecs !== null) {
    const latest = await ethers.provider.getBlock("latest");
    if (latest === null)
      throw new Error(
        "the provider returned no latest block; the freeze sunset is counted from chain time, so the deploy stops here.",
      );
    freezeSunsetAt = BigInt(latest.timestamp) + guards.freezeSunsetSecs;
  }
  console.log();

  // Every addition the deployer cannot make itself waits the governance delay as one Timelock batch: the standby
  // keystore and settlement modules through the registry, the entry policy's listings and its installation on
  // the pool. The record holds the exact calls; the Gov Safe schedules them and executes after the delay.
  const registryIface = verifierRegistry.interface;
  const governanceCalls: GovernanceCall[] = [
    {
      label: "set the seeded successor as the registry's standby keystore",
      target: verifierRegistryAddr,
      value: "0",
      data: registryIface.encodeFunctionData("setStandbyKeystore", [
        successorAddr,
        true,
      ]),
    },
  ];
  if (kage !== null && kagePreflight !== null) {
    governanceCalls.push(
      kageModuleRegistration(
        verifierRegistryAddr,
        kage.settlement,
        kage.verifier,
        kage.layout,
        kagePreflight,
      ),
    );
  }
  governanceCalls.push(
    ...guardCalls({
      entry: entryPolicy,
      guards,
      entryPolicy: entryPolicyAddr,
      pool: darkPoolAddr,
      exitQueue: exitQueueAddr,
      freezeSunsetAt,
    }),
  );
  if (entryPolicyAddr !== null) {
    governanceCalls.push({
      label: "install the entry policy on the pool",
      target: darkPoolAddr,
      value: "0",
      data: darkPool.interface.encodeFunctionData("setAssetPolicy", [
        entryPolicyAddr,
      ]),
    });
  }
  // Last, so the pool opens only with every call above in force. `unpause` reverts on a pool that is not paused,
  // so the batch executes only after the guardian's launch soft pause: no entry lands before the guards do.
  governanceCalls.push({
    label: "open the pool: lift the guardian's launch soft pause",
    target: darkPoolAddr,
    value: "0",
    data: darkPool.interface.encodeFunctionData("unpause"),
  });
  const batch = governanceBatch(governanceCalls, ethers.id(baseName));

  const recordedCoreContracts: Record<string, string> = {
    poseidon2: poseidon2Addr,
    darkPoolAdmin: darkPoolLibraries.DarkPoolAdmin,
    darkPoolModules: darkPoolLibraries.DarkPoolModules,
    outflowLedger: darkPoolLibraries.OutflowLedger,
    ...Object.fromEntries(
      [...verifierAddresses].map(([spec, address]) => [
        recordKey(spec),
        address,
      ]),
    ),
    keystore: keystoreAddr,
    standbyKeystore: successorAddr,
    timelock: timelockAddr,
    verifierRegistry: verifierRegistryAddr,
    darkPool: darkPoolAddr,
    bundleExecutor: bundleExecutorAddr,
    groupBoard: groupBoardAddr,
    complianceRegistry: complianceRegistryAddr,
    ...(nox === null
      ? {}
      : {
          noxRegistry: await nox.registry.getAddress(),
          noxRewardPool: await nox.rewardPool.getAddress(),
          noxSandboxImplementation: nox.sandboxImplementation,
          noxEntryPoint: await nox.entryPoint.getAddress(),
          howlPaymentAdapter: howlPaymentAdapterAddr ?? "",
          stakingToken: nox.stakingToken,
        }),
    ...(dev.stakingToken === null ? {} : { devStakingToken: dev.stakingToken }),
    ...(kage === null
      ? {}
      : { kageRegistry: kage.registry, kageSettlement: kage.settlement }),
    ...(entryPolicyAddr === null ? {} : { assetEntryPolicy: entryPolicyAddr }),
    exitQueue: exitQueueAddr,
  };
  const proxies: [string, string][] = [
    ["darkPool", darkPoolAddr],
    ...(nox === null
      ? []
      : ([
          ["noxRegistry", await nox.registry.getAddress()],
          ["noxRewardPool", await nox.rewardPool.getAddress()],
        ] as [string, string][])),
    ...(kage === null
      ? []
      : [["kageRegistry", kage.registry] as [string, string]]),
  ];
  const coreContractCodeHashes = Object.fromEntries(
    await Promise.all(
      Object.entries(recordedCoreContracts).map(async ([name, address]) => {
        const code = await ethers.provider.getCode(address);
        if (code === "0x") {
          throw new Error(
            `${name} has no deployed code before governance preflight`,
          );
        }
        return [name, ethers.keccak256(code)];
      }),
    ),
  );
  // Every circuit id of the table: the genesis verifier, or the held-shut stub for a rule id. A verifier's identity
  // is its runtime code hash; the key hash names the key it was generated from.
  const verifierSlots = table.slots.map((s) => ({
    circuitId: s.circuitId,
    constant: s.constant,
    statementLength: s.statementLength,
    exit: s.exit,
    verifier: s.verifier === null ? REVERTING_VERIFIER.name : s.verifier.name,
    address: s.verifier === null ? null : addressOf(s.verifier),
    heldShut: s.verifier === null,
    codeHash:
      s.verifier === null
        ? null
        : coreContractCodeHashes[recordKey(s.verifier)],
    vkHash: s.verifier === null ? null : vkHashes[s.verifier.name],
  }));
  const proxySlots: Record<string, { impl: string; admin: string }> = {};
  const proxyImplementationCodeHashes: Record<string, string> = {};
  for (const [name, address] of proxies) {
    const implementation = await slot(address, IMPL_SLOT);
    const admin = await slot(address, ADMIN_SLOT);
    const implementationCode = await ethers.provider.getCode(implementation);
    if (implementationCode === "0x") {
      throw new Error(
        `${name} implementation has no code before governance preflight`,
      );
    }
    proxySlots[name] = { impl: implementation, admin };
    proxyImplementationCodeHashes[name] = ethers.keccak256(implementationCode);
  }

  const kageRecord =
    kage === null
      ? null
      : {
          registry: kage.registry,
          settlement: kage.settlement,
          verifier: kage.verifier,
          settleCircuitId: Number(table.constants.get("CIRCUIT_SWAP_SETTLE")),
          stakingToken: kage.stakingToken,
          stakingTokenDecimals: Number(kage.params.decimals),
          minStake: kage.params.minStake.toString(),
          minStakeFloor: kage.params.minStakeFloor.toString(),
          exitDelaySeconds: Number(kage.params.exitDelay),
          moduleLayout: Object.fromEntries(
            Object.entries(kage.layout).map(([k, v]) => [k, Number(v)]),
          ),
          // Registered in the governance batch when the preflight side proofs were supplied; otherwise
          // scripts/check-kage-module.ts builds the call from this record and a preflight file.
          registrationQueued: kagePreflight !== null,
        };

  console.log("Step 10: Governance wiring...");
  // CANCELLER must NOT go to the DarkPool PAUSER holder. OZ TimelockController is its own DEFAULT_ADMIN, so
  // revoking a canceller must itself be scheduled through the timelock, where that same canceller can cancel the
  // revocation. An entity holding both PAUSER and CANCELLER could therefore keep the soft pause on by cancelling
  // every unpause. Withdraws and adaptor spends stay open under a soft pause, so that is a halt of new activity
  // rather than a freeze of funds, but the roles stay split so a 2-of-3 minority cannot impose it. The security
  // council holds the hard pause and no Timelock role: a hard pause ends by itself after 72 h in the pause state it
  // started from, and no governance action extends it. Enforced by the verification step.
  const tl = (fn: string, ...args: unknown[]): Promise<unknown> =>
    timelock.getFunction(fn)(...args);
  const CANCELLER_ROLE = String(await tl("CANCELLER_ROLE"));
  const PROPOSER_ROLE = String(await tl("PROPOSER_ROLE"));
  const EXECUTOR_ROLE = String(await tl("EXECUTOR_ROLE"));
  const grant = async (role: string, account: string): Promise<void> =>
    sent("TimelockController.grantRole", (o) =>
      timelock.getFunction("grantRole")(role, account, o),
    );
  await grant(CANCELLER_ROLE, govSafe);
  console.log(`  Granted Timelock CANCELLER_ROLE to govSafe ${govSafe}`);
  // DarkPool PAUSER was granted to the guardian in initialize (deployer cannot grant it post-init).
  console.log();

  const misWiring: MisWiringContext = {
    grantCanceller: (account: string) => grant(CANCELLER_ROLE, account),
    grantTimelockRole: (role: string, account: string) => grant(role, account),
    cancellerRole: CANCELLER_ROLE,
    proposerRole: PROPOSER_ROLE,
    executorRole: EXECUTOR_ROLE,
    govSafe,
    guardianSafe,
    securityCouncilSafe: councilSafe,
    deployer: deployerAddress,
  };
  if (options.afterGovernanceWiring !== undefined) {
    await options.afterGovernanceWiring(misWiring);
  }

  console.log("Step 11: Preflight, before the point of no return...");
  // Everything here is a pure predicate over state that Step 10 has already fixed, so it is checked
  // BEFORE the renounce. Validating after the deployer has given up DEFAULT_ADMIN leaves a failure that
  // cannot be repaired: the roles are wrong and nobody outside the Timelock can still change them.
  const pool = (fn: string, ...args: unknown[]): Promise<unknown> =>
    darkPool.getFunction(fn)(...args);
  const hasRole = async (
    contract: BaseContract,
    role: string,
    account: string,
  ): Promise<boolean> =>
    Boolean(await contract.getFunction("hasRole")(role, account));
  const PAUSER_ROLE = String(await pool("PAUSER_ROLE"));
  const HARD_PAUSER_ROLE = String(await pool("HARD_PAUSER_ROLE"));
  const DP_UPGRADER = String(await pool("UPGRADER_ROLE"));
  const DP_VERIFIER_REGISTRY = String(
    await registryRead("VERIFIER_REGISTRY_ROLE"),
  );

  // The complete CANCELLER holder set, read from the log rather than probed address by address. The
  // Timelock was deployed in this run, so scanning from its deploy block sees every grant that exists,
  // including the constructor's automatic grant to each proposer.
  const cancellerHolders = new Set<string>();
  const scanTo = await ethers.provider.getBlockNumber();
  for (const ev of await queryFilterChunked(
    timelock,
    timelock.filters.RoleGranted(CANCELLER_ROLE),
    timelockDeployBlock,
    scanTo,
  )) {
    if ("args" in ev)
      cancellerHolders.add(
        ethers.getAddress(String(ev.args.getValue("account"))),
      );
  }
  for (const ev of await queryFilterChunked(
    timelock,
    timelock.filters.RoleRevoked(CANCELLER_ROLE),
    timelockDeployBlock,
    scanTo,
  )) {
    if ("args" in ev)
      cancellerHolders.delete(
        ethers.getAddress(String(ev.args.getValue("account"))),
      );
  }

  const deployerMustNotHoldYet: {
    label: string;
    contract: BaseContract;
    role: string;
  }[] = [
    {
      label: "DarkPool.DEFAULT_ADMIN",
      contract: darkPool,
      role: DEFAULT_ADMIN_ROLE,
    },
    { label: "DarkPool.UPGRADER", contract: darkPool, role: DP_UPGRADER },
    { label: "DarkPool.PAUSER", contract: darkPool, role: PAUSER_ROLE },
    {
      label: "DarkPool.VERIFIER_REGISTRY",
      contract: darkPool,
      role: DP_VERIFIER_REGISTRY,
    },
    {
      label: "DarkPool.HARD_PAUSER",
      contract: darkPool,
      role: HARD_PAUSER_ROLE,
    },
    { label: "Timelock.PROPOSER", contract: timelock, role: PROPOSER_ROLE },
    { label: "Timelock.EXECUTOR", contract: timelock, role: EXECUTOR_ROLE },
    { label: "Timelock.CANCELLER", contract: timelock, role: CANCELLER_ROLE },
    ...(nox === null
      ? []
      : [
          {
            label: "NoxRegistry.DEFAULT_ADMIN",
            contract: nox.registry,
            role: DEFAULT_ADMIN_ROLE,
          },
          {
            label: "NoxRegistry.UPGRADER",
            contract: nox.registry,
            role: String(await nox.registry.getFunction("UPGRADER_ROLE")()),
          },
          {
            label: "NoxRewardPool.DEFAULT_ADMIN",
            contract: nox.rewardPool,
            role: DEFAULT_ADMIN_ROLE,
          },
          {
            label: "NoxRewardPool.UPGRADER",
            contract: nox.rewardPool,
            role: String(await nox.rewardPool.getFunction("UPGRADER_ROLE")()),
          },
          {
            label: "NoxRewardPool.ADMIN",
            contract: nox.rewardPool,
            role: nox.poolAdminRole,
          },
        ]),
    ...(entryPolicyContract === null
      ? []
      : [
          {
            label: "AssetEntryPolicy.DEFAULT_ADMIN",
            contract: entryPolicyContract,
            role: DEFAULT_ADMIN_ROLE,
          },
        ]),
  ];
  for (const check of deployerMustNotHoldYet) {
    if (await hasRole(check.contract, check.role, deployerAddress)) {
      throw new Error(
        `SECURITY: deployer EOA holds ${check.label}; aborting before the renounce.`,
      );
    }
  }

  const equal = (a: unknown, b: string): boolean =>
    ethers.getAddress(String(a)) === ethers.getAddress(b);
  const [spendKeystore] = (await pool("spendContext")) as [
    string,
    ...unknown[],
  ];
  const wiring: { label: string; ok: boolean }[] = [
    {
      label: "Timelock is DarkPool DEFAULT_ADMIN",
      ok: await hasRole(darkPool, DEFAULT_ADMIN_ROLE, timelockAddr),
    },
    {
      label: "Timelock is DarkPool UPGRADER",
      ok: await hasRole(darkPool, DP_UPGRADER, timelockAddr),
    },
    {
      label:
        "DarkPool holds the recorded compliance key under the deployed compliance key verifier, the registry's live entry of that slot",
      ok:
        equal(
          await registryRead("liveVerifier", keyVerifierSlot.circuitId),
          addressOf(keyVerifierSpec),
        ) &&
        equal(
          await IPoolGuards__factory.connect(
            darkPoolAddr,
            ethers.provider,
          ).complianceKeyVerifier(),
          addressOf(keyVerifierSpec),
        ) &&
        String((await pool("complianceKey")) as unknown[]) ===
          [...compliance.pk, 1n].join(),
    },
    {
      label: "Guardian is DarkPool PAUSER",
      ok: await hasRole(darkPool, PAUSER_ROLE, guardianSafe),
    },
    {
      label:
        "Security council is DarkPool HARD_PAUSER; neither the guardian nor the Gov Safe nor the Timelock is",
      ok:
        (await hasRole(darkPool, HARD_PAUSER_ROLE, councilSafe)) &&
        !(await hasRole(darkPool, HARD_PAUSER_ROLE, guardianSafe)) &&
        !(await hasRole(darkPool, HARD_PAUSER_ROLE, govSafe)) &&
        !(await hasRole(darkPool, HARD_PAUSER_ROLE, timelockAddr)),
    },
    // The separation that keeps a soft pause liftable. If one entity ever holds both, it can pause and then cancel
    // every unpause, and the revocation of its own CANCELLER is equally cancellable.
    {
      label:
        "DarkPool PAUSER does NOT hold Timelock CANCELLER (no freeze deadlock)",
      ok: !(await hasRole(timelock, CANCELLER_ROLE, guardianSafe)),
    },
    {
      label: "DarkPool spends through the deployed Keystore",
      ok: equal(spendKeystore, keystoreAddr),
    },
    {
      label: `Keystore runs the generated register and rotate verifiers with a ${ksRootWindow}s root window`,
      ok:
        equal(
          await keystore.getFunction("registerVerifier")(),
          addressOf(KEYSTORE_REGISTER_VERIFIER),
        ) &&
        equal(
          await keystore.getFunction("rotateVerifier")(),
          addressOf(KEYSTORE_ROTATE_VERIFIER),
        ) &&
        BigInt(String(await keystore.getFunction("rootWindow")())) ===
          ksRootWindow,
    },
    {
      label:
        "The successor keystore continues the live keystore from a root the live keystore holds",
      ok:
        equal(await successor.getFunction("predecessor")(), keystoreAddr) &&
        String(await successor.getFunction("seedRoot")()) === seedRoot &&
        Boolean(await keystore.getFunction("isRecentRoot")(seedRoot)) &&
        equal(
          await successor.getFunction("registerVerifier")(),
          addressOf(KEYSTORE_REGISTER_VERIFIER),
        ) &&
        equal(
          await successor.getFunction("rotateVerifier")(),
          addressOf(KEYSTORE_ROTATE_VERIFIER),
        ) &&
        BigInt(String(await successor.getFunction("rootWindow")())) ===
          ksRootWindow,
    },
    {
      label:
        "Every circuit id holds its table verifier, or nothing while held shut",
      ok: (
        await Promise.all(
          table.slots.map(async (s) => {
            const slotValue = String(await pool("verifier", s.circuitId));
            return s.verifier === null
              ? slotValue === ethers.ZeroAddress
              : equal(slotValue, addressOf(s.verifier));
          }),
        )
      ).every(Boolean),
    },
    {
      label:
        "VerifierRegistry is bound to DarkPool and is the only, self-administered VERIFIER_REGISTRY holder",
      ok:
        equal(await registryRead("pool"), darkPoolAddr) &&
        (await hasRole(darkPool, DP_VERIFIER_REGISTRY, verifierRegistryAddr)) &&
        String(await pool("getRoleAdmin", DP_VERIFIER_REGISTRY)) ===
          DP_VERIFIER_REGISTRY &&
        !(await hasRole(darkPool, DP_VERIFIER_REGISTRY, timelockAddr)),
    },
    {
      label:
        `VerifierRegistry governor is the Timelock with a ${timelockMinDelay}s delay floor; its guardian is the ` +
        "Guardian Safe and its security council, the only exit suspender, is the DarkPool hard pauser",
      ok:
        equal(await registryRead("governor"), timelockAddr) &&
        BigInt(String(await registryRead("minGovernorDelay"))) ===
          timelockMinDelay &&
        equal(await registryRead("guardian"), guardianSafe) &&
        equal(await registryRead("securityCouncil"), councilSafe) &&
        !(await registryRead("launchControlBurned")) &&
        BigInt(String(await registryRead("cryptographicEmergencySince"))) ===
          0n,
    },
    {
      label:
        "VerifierRegistry records every live slot of the table and holds the rest shut with the reverting stub",
      ok:
        equal(await registryRead("heldShutVerifier"), revertingVerifierAddr) &&
        (
          await Promise.all(
            table.slots.map(async (s) => {
              const live = String(
                await registryRead("liveVerifier", s.circuitId),
              );
              return s.verifier === null
                ? live === ethers.ZeroAddress
                : equal(live, addressOf(s.verifier));
            }),
          )
        ).every(Boolean),
    },
    {
      label:
        "The registry holds no standby keystore yet (the governance batch sets the seeded successor)",
      ok: String(await registryRead("standbyKeystore")) === ethers.ZeroAddress,
    },
    {
      label: "BundleExecutor is linked to DarkPool",
      ok: equal(await bundleExecutor.getFunction("DARK_POOL")(), darkPoolAddr),
    },
    {
      label: "Gov Safe is Timelock PROPOSER, EXECUTOR and CANCELLER",
      ok:
        (await hasRole(timelock, PROPOSER_ROLE, govSafe)) &&
        (await hasRole(timelock, EXECUTOR_ROLE, govSafe)) &&
        (await hasRole(timelock, CANCELLER_ROLE, govSafe)),
    },
    // The veto set, pinned positively and exhaustively. A negative check alone would still pass if a
    // third party held CANCELLER, and OZ grants it automatically to every proposer.
    {
      label: `Timelock CANCELLER holder set is exactly {govSafe} (found ${[...cancellerHolders].join(", ") || "none"})`,
      ok: cancellerHolders.size === 1 && cancellerHolders.has(govSafe),
    },
    {
      label: "Timelock self-administers",
      ok: await hasRole(timelock, DEFAULT_ADMIN_ROLE, timelockAddr),
    },
    {
      label: `Timelock min delay is ${timelockMinDelay}s`,
      ok: BigInt(String(await tl("getMinDelay"))) === timelockMinDelay,
    },
    {
      label: `DEFAULT_ADMIN transfer delay is ${adminTransferDelay}s on every admin-rules contract`,
      ok: (
        await Promise.all(
          [
            darkPool,
            ...(nox === null ? [] : [nox.registry, nox.rewardPool]),
            ...(kage === null ? [] : [kage.registryContract]),
            ...(entryPolicyContract === null ? [] : [entryPolicyContract]),
          ].map(
            async (contract) =>
              BigInt(
                String(await contract.getFunction("defaultAdminDelay")()),
              ) === adminTransferDelay,
          ),
        )
      ).every(Boolean),
    },
  ];
  if (nox !== null) {
    const rewardPoolAddr = await nox.rewardPool.getAddress();
    const entryPointAddr = await nox.entryPoint.getAddress();
    wiring.push(
      {
        label:
          "Timelock is NoxRegistry and NoxRewardPool DEFAULT_ADMIN; Guardian is NoxRewardPool ADMIN",
        ok:
          (await hasRole(nox.registry, DEFAULT_ADMIN_ROLE, timelockAddr)) &&
          (await hasRole(nox.rewardPool, DEFAULT_ADMIN_ROLE, timelockAddr)) &&
          (await hasRole(nox.rewardPool, nox.poolAdminRole, guardianSafe)),
      },
      {
        label:
          "NoxEntryPoint holds RewardPool ENTRYPOINT_ROLE and is linked to it and its sandbox",
        ok:
          (await hasRole(nox.rewardPool, nox.entryPointRole, entryPointAddr)) &&
          equal(
            await nox.entryPoint.getFunction("REWARD_POOL")(),
            rewardPoolAddr,
          ) &&
          equal(
            await nox.entryPoint.getFunction("SANDBOX_IMPLEMENTATION")(),
            nox.sandboxImplementation,
          ),
      },
      {
        label: "Every configured Nox fee asset is supported and classified",
        ok: (
          await Promise.all(
            nox.feeAssets.map(async (asset) =>
              Boolean(
                (await nox.rewardPool.getFunction("isSupportedAsset")(asset)) &&
                (await nox.rewardPool.getFunction("isAssetClassified")(asset)),
              ),
            ),
          )
        ).every(Boolean),
      },
    );
    if (howlPaymentAdapterAddr !== null) {
      const adapter = await ethers.getContractAt(
        "HowlPaymentAdapter",
        howlPaymentAdapterAddr,
      );
      wiring.push({
        label: "HowlPaymentAdapter is linked to DarkPool and NoxEntryPoint",
        ok:
          equal(await adapter.DARK_POOL(), darkPoolAddr) &&
          equal(await adapter.ENTRY_POINT(), entryPointAddr),
      });
    }
  }
  if (kage !== null) {
    const registry = kage.registryContract;
    const read = (contract: BaseContract, fn: string): Promise<unknown> =>
      contract.getFunction(fn)();
    wiring.push(
      {
        label:
          "KageSettlement is linked to DarkPool and its verifier serves no module yet",
        ok:
          equal(
            await read(kage.settlementContract, "DARK_POOL"),
            darkPoolAddr,
          ) &&
          String(await registryRead("settlementModuleOf", kage.verifier)) ===
            ethers.ZeroAddress,
      },
      {
        label: `KageRegistry stakes ${kage.stakingToken} (${kage.params.decimals} decimals): min ${kage.params.minStake}, floor ${kage.params.minStakeFloor}, exit delay ${kage.params.exitDelay}s`,
        ok:
          equal(await read(registry, "stakingToken"), kage.stakingToken) &&
          BigInt(String(await read(registry, "minStake"))) ===
            kage.params.minStake &&
          BigInt(String(await read(registry, "minStakeFloor"))) ===
            kage.params.minStakeFloor &&
          BigInt(String(await read(registry, "exitDelay"))) ===
            kage.params.exitDelay,
      },
      {
        label: "KageRegistry DEFAULT_ADMIN is the Timelock",
        ok: equal(await read(registry, "defaultAdmin"), timelockAddr),
      },
    );
  }
  if (entryPolicyContract !== null) {
    wiring.push({
      label: `AssetEntryPolicy admin is the Timelock, its guardian the Guardian Safe, mode ${entryPolicy.mode}, nothing listed yet`,
      ok:
        equal(
          await entryPolicyContract.getFunction("defaultAdmin")(),
          timelockAddr,
        ) &&
        (await hasRole(
          entryPolicyContract,
          String(await entryPolicyContract.getFunction("GUARDIAN_ROLE")()),
          guardianSafe,
        )) &&
        Number(await entryPolicyContract.getFunction("mode")()) ===
          (entryPolicy.mode === "allowlist" ? 0 : 1) &&
        String(await pool("assetPolicy")) === ethers.ZeroAddress,
    });
  }
  const exitQueueView = await ethers.getContractAt("ExitQueue", exitQueueAddr);
  wiring.push({
    label: `ExitQueue serves only this pool and waits ${guards.exitQueueDelay}s; the pool binds it in the opening batch`,
    ok:
      equal(await exitQueueView.pool(), darkPoolAddr) &&
      (await exitQueueView.delay()) === guards.exitQueueDelay,
  });
  for (const w of wiring) {
    console.log(`  [${w.ok ? "ok" : "FAIL"}] ${w.label}`);
    if (!w.ok) throw new Error(`SECURITY: wiring check failed: ${w.label}`);
  }

  // The wiring checks pin named holders. The deployer key administers the Timelock until the renounce, so it
  // could grant any Timelock role, or run an operation, for anyone; with a zero delay that operation lands at
  // once. This pins every holder of every role on every governed contract, the Timelock's operation log and
  // the proxy implementations, before the renounce and again after it.
  const integrityProbe = new Map<string, string>([
    [deployerAddress, "deployer"],
    [timelockAddr, "timelock"],
    [govSafe, "govSafe"],
    [guardianSafe, "guardianSafe"],
    [councilSafe, "securityCouncilSafe"],
    [verifierRegistryAddr, "verifierRegistry"],
    ...(nox === null
      ? []
      : ([[await nox.entryPoint.getAddress(), "noxEntryPoint"]] as [
          string,
          string,
        ][])),
  ]);
  const roleOf = async (
    contract: BaseContract,
    name: string,
  ): Promise<string> => String(await contract.getFunction(name)());
  const roleTables: {
    label: string;
    contract: BaseContract;
    roles: RoleExpectation[];
  }[] = [
    {
      label: "DarkPool",
      contract: darkPool,
      roles: [
        { name: "PAUSER_ROLE", role: PAUSER_ROLE, holders: [guardianSafe] },
        {
          name: "HARD_PAUSER_ROLE",
          role: HARD_PAUSER_ROLE,
          holders: [councilSafe],
        },
        { name: "UPGRADER_ROLE", role: DP_UPGRADER, holders: [timelockAddr] },
        {
          name: "VERIFIER_REGISTRY_ROLE",
          role: DP_VERIFIER_REGISTRY,
          holders: [verifierRegistryAddr],
        },
      ],
    },
    {
      label: "ComplianceRegistry",
      contract: complianceRegistry,
      roles: [
        {
          name: "COMMITTEE_ADMIN_ROLE",
          role: await roleOf(complianceRegistry, "COMMITTEE_ADMIN_ROLE"),
          holders: [timelockAddr],
        },
        {
          name: "MEMBER_ROLE",
          role: await roleOf(complianceRegistry, "MEMBER_ROLE"),
          holders: [],
        },
      ],
    },
  ];
  if (nox !== null) {
    roleTables.push(
      {
        label: "NoxRegistry",
        contract: nox.registry,
        roles: [
          {
            name: "CONFIG_ROLE",
            role: await roleOf(nox.registry, "CONFIG_ROLE"),
            holders: [timelockAddr],
          },
          {
            name: "SLASHER_ROLE",
            role: await roleOf(nox.registry, "SLASHER_ROLE"),
            holders: [guardianSafe],
          },
          {
            name: "UPGRADER_ROLE",
            role: await roleOf(nox.registry, "UPGRADER_ROLE"),
            holders: [timelockAddr],
          },
        ],
      },
      {
        label: "NoxRewardPool",
        contract: nox.rewardPool,
        roles: [
          {
            name: "ADMIN_ROLE",
            role: nox.poolAdminRole,
            holders: [guardianSafe],
          },
          {
            name: "DISTRIBUTOR_ROLE",
            role: await roleOf(nox.rewardPool, "DISTRIBUTOR_ROLE"),
            holders: [guardianSafe],
          },
          {
            name: "ENTRYPOINT_ROLE",
            role: nox.entryPointRole,
            holders: [await nox.entryPoint.getAddress()],
          },
          {
            name: "UPGRADER_ROLE",
            role: await roleOf(nox.rewardPool, "UPGRADER_ROLE"),
            holders: [timelockAddr],
          },
        ],
      },
    );
  }
  if (kage !== null) {
    const registry = kage.registryContract;
    roleTables.push({
      label: "KageRegistry",
      contract: registry,
      roles: [
        {
          name: "SLASHER_ROLE",
          role: await roleOf(registry, "SLASHER_ROLE"),
          holders: [guardianSafe],
        },
        {
          name: "CONFIG_ROLE",
          role: await roleOf(registry, "CONFIG_ROLE"),
          holders: [timelockAddr],
        },
        {
          name: "UPGRADER_ROLE",
          role: await roleOf(registry, "UPGRADER_ROLE"),
          holders: [timelockAddr],
        },
      ],
    });
  }
  if (entryPolicyContract !== null) {
    roleTables.push({
      label: "AssetEntryPolicy",
      contract: entryPolicyContract,
      roles: [
        {
          name: "GUARDIAN_ROLE",
          role: await roleOf(entryPolicyContract, "GUARDIAN_ROLE"),
          holders: [guardianSafe],
        },
      ],
    });
  }
  const governanceIntegrity = async (
    timelockAdmins: readonly string[],
  ): Promise<string[]> => {
    const problems = await roleHolderProblems(
      "Timelock",
      timelock,
      startBlock,
      [
        {
          name: "DEFAULT_ADMIN_ROLE",
          role: DEFAULT_ADMIN_ROLE,
          holders: timelockAdmins,
        },
        { name: "PROPOSER_ROLE", role: PROPOSER_ROLE, holders: [govSafe] },
        { name: "EXECUTOR_ROLE", role: EXECUTOR_ROLE, holders: [govSafe] },
        { name: "CANCELLER_ROLE", role: CANCELLER_ROLE, holders: [govSafe] },
      ],
      integrityProbe,
    );
    for (const table of roleTables) {
      problems.push(
        ...(await roleHolderProblems(
          table.label,
          table.contract,
          startBlock,
          [
            {
              name: "DEFAULT_ADMIN_ROLE",
              role: DEFAULT_ADMIN_ROLE,
              holders: [timelockAddr],
            },
            ...table.roles,
          ],
          integrityProbe,
        )),
      );
    }
    const operations =
      (
        await queryFilterChunked(
          timelock,
          timelock.filters.CallScheduled(),
          timelockDeployBlock,
          await ethers.provider.getBlockNumber(),
        )
      ).length +
      (
        await queryFilterChunked(
          timelock,
          timelock.filters.CallExecuted(),
          timelockDeployBlock,
          await ethers.provider.getBlockNumber(),
        )
      ).length;
    if (operations > 0) {
      problems.push(
        `Timelock ${timelockAddr} logged ${operations} scheduled or executed call(s); a fresh deployment has none`,
      );
    }
    for (const [name, address] of proxies) {
      const implementation = await slot(address, IMPL_SLOT);
      if (implementation !== proxySlots[name].impl) {
        problems.push(
          `${name} implementation is ${implementation}, deployed ${proxySlots[name].impl}`,
        );
      }
    }
    return problems;
  };
  const integrityScope = ["Timelock", ...roleTables.map((t) => t.label)].join(
    ", ",
  );
  const preflightProblems = await withRetries(
    "governance integrity check",
    () => governanceIntegrity([timelockAddr, deployerAddress]),
  );
  for (const problem of preflightProblems) console.log(`  [FAIL] ${problem}`);
  if (preflightProblems.length > 0) {
    throw new Error(
      `SECURITY: governance integrity check failed: ${preflightProblems.join("; ")}`,
    );
  }
  console.log(
    `  [ok] Every role on ${integrityScope} is held by exactly its intended holders`,
  );
  console.log(
    "  [ok] Timelock has no scheduled or executed operation; proxy implementations are unchanged",
  );
  // Read here, before the renounce, so a missing or malformed manifest aborts while the deployer can
  // still fix the topology rather than after it has given up admin.
  const openzeppelinManifest = await readManifest(
    proxies.map(([, address]) => address),
    !relaxLocalRules,
  );
  console.log(
    `  Storage-layout manifest: ${openzeppelinManifest === null ? "none (optional on this network)" : "captured"}`,
  );
  console.log("  Governance topology verified; proceeding to renounce.");
  let adaptorAddr = "";
  let adaptorCodeHash = "";
  let postRenounceVerified = false;
  // Everything after the renounce is past the point where a re-run is safe, so the addresses are on disk
  // first. Only the timestamped record: the latest pointer the governance scripts read waits for the
  // post-renounce re-check.
  await writeRecord(false);
  console.log(`  Pre-renounce snapshot: ${deployFile}`);
  console.log();

  if (options.beforeRenounce !== undefined) {
    await options.beforeRenounce(misWiring);
  }

  console.log("Step 11b: Renouncing deployer's Timelock admin...");
  await sent("TimelockController.renounceRole", (o) =>
    timelock.getFunction("renounceRole")(
      DEFAULT_ADMIN_ROLE,
      deployerAddress,
      o,
    ),
  );
  console.log("  Deployer renounced Timelock DEFAULT_ADMIN.");
  console.log();

  console.log("Step 12: Asserting the renounce landed...");
  // Only the Timelock admin is renounce-dependent. Every other holding was decided before the preflight
  // and is checked there, so the sole post-renounce assertion is that the renounce itself took effect.
  if (await hasRole(timelock, DEFAULT_ADMIN_ROLE, deployerAddress)) {
    throw new Error(
      "SECURITY: deployer EOA still holds Timelock.DEFAULT_ADMIN after renouncing; aborting.",
    );
  }
  // Re-run over the window between the preflight and the renounce, in which the deployer key could still act.
  const postRenounceProblems = await withRetries(
    "post-renounce integrity check",
    () => governanceIntegrity([timelockAddr]),
  );
  for (const problem of postRenounceProblems) {
    console.log(`  [FAIL] ${problem}`);
  }
  if (postRenounceProblems.length > 0) {
    throw new Error(
      `SECURITY: after the renounce, ${postRenounceProblems.join("; ")}. Do not use this deployment; ` +
        "redeploy from a fresh deployer key.",
    );
  }
  console.log(
    `  [ok] Every role on ${integrityScope} is still held by exactly its intended holders`,
  );
  postRenounceVerified = true;
  console.log("  No EOA holds any privileged role.");
  console.log();

  console.log("Step 13: EIP-1967 proxy slots...");
  for (const [name, slots] of Object.entries(proxySlots)) {
    console.log(
      `  ${name}: impl=${slots.impl} admin=${slots.admin} (UUPS admin slot is 0)`,
    );
  }
  console.log();

  // The adaptor is optional and its deploy can revert on a bad router. Persist everything known so far
  // first, so a failure here costs the adaptor rather than the whole record.
  await writeRecord(true);
  if (swapRouter !== null) {
    console.log("Step 14: UniswapAdaptor...");
    const adaptor = await (
      await ethers.getContractFactory("UniswapAdaptor", {
        libraries: { Poseidon2: poseidon2Addr },
        signer: deployer,
      })
    ).deploy(darkPoolAddr, swapRouter, ov("UniswapAdaptor"));
    await adaptor.waitForDeployment();
    adaptorAddr = await adaptor.getAddress();
    adaptorCodeHash = ethers.keccak256(
      await ethers.provider.getCode(adaptorAddr),
    );
    console.log(`  UniswapAdaptor: ${adaptorAddr}`);
    console.log();
  }

  if (!isLocal && process.env.SKIP_EXPLORER_VERIFY !== "true") {
    console.log("Step 15: Block-explorer verification (best-effort)...");
    await tryVerify(poseidon2Addr, []);
    for (const name of [
      "DarkPoolAdmin",
      "DarkPoolModules",
      "OutflowLedger",
    ] as const)
      await tryVerify(darkPoolLibraries[name], []);
    for (const [spec, address] of verifierAddresses) {
      await tryVerify(address, [], `${spec.source}:${spec.contract}`);
    }
    await tryVerify(keystoreAddr, [
      addressOf(KEYSTORE_REGISTER_VERIFIER),
      addressOf(KEYSTORE_ROTATE_VERIFIER),
      ksRootWindow.toString(),
    ]);
    await tryVerify(successorAddr, [
      addressOf(KEYSTORE_REGISTER_VERIFIER),
      addressOf(KEYSTORE_ROTATE_VERIFIER),
      ksRootWindow.toString(),
      keystoreAddr,
      seedRoot,
    ]);
    await tryVerify(timelockAddr, [
      timelockMinDelay.toString(),
      [govSafe],
      [govSafe],
      deployerAddress,
    ]);
    await tryVerify(bundleExecutorAddr, [darkPoolAddr]);
    await tryVerify(groupBoardAddr, []);
    if (kage !== null) await tryVerify(kage.settlement, [darkPoolAddr]);
    console.log();
  }

  // Built on demand so it can be written more than once: everything deployed so far is persisted before
  // the optional adaptor step, then refreshed after it. A record that only exists at the very end is a
  // record that a late failure destroys.
  function buildRecord(endBlock: number): Record<string, unknown> {
    const deployedContracts = {
      ...recordedCoreContracts,
      uniswapAdaptor: adaptorAddr,
    };
    const contractCodeHashes = {
      ...coreContractCodeHashes,
      ...(adaptorCodeHash === "" ? {} : { uniswapAdaptor: adaptorCodeHash }),
    };
    return {
      meta: {
        network: network.name,
        chainId: Number(chainId),
        deployer: deployerAddress,
        signer: target.signer.kind,
        deployedAt: startTime,
        startBlock,
        endBlock,
        postRenounceVerified,
        config: {
          file: path.relative(CONTRACTS_ROOT, config.file),
          sha256: crypto
            .createHash("sha256")
            .update(fs.readFileSync(config.file))
            .digest("hex"),
        },
      },
      governance: {
        timelock: timelockAddr,
        timelockMinDelaySeconds: Number(timelockMinDelay),
        adminTransferDelaySeconds: Number(adminTransferDelay),
        govSafe,
        guardianSafe,
        securityCouncilSafe: councilSafe,
        safeOwners: Object.fromEntries(
          safeOwnerships.map((safe) => [
            safe.label,
            { owners: safe.owners, threshold: Number(safe.threshold) },
          ]),
        ),
        // The calls the Gov Safe schedules as one Timelock batch right after this deploy, once the guardian has
        // soft-paused the pool. Until it executes, the registry has no standby keystore, the entry policy is not
        // installed and the pool stays paused.
        queue: {
          calls: governanceCalls,
          batch,
        },
      },
      keystore: {
        live: keystoreAddr,
        standby: successorAddr,
        seedRoot,
        rootWindowSeconds: Number(ksRootWindow),
        registerVerifier: addressOf(KEYSTORE_REGISTER_VERIFIER),
        rotateVerifier: addressOf(KEYSTORE_ROTATE_VERIFIER),
      },
      compliance: {
        source: compliance.source,
        publicKeyX: compliance.pk[0].toString(),
        publicKeyY: compliance.pk[1].toString(),
        keyVerifier: addressOf(keyVerifierSpec),
        ceremony:
          compliance.ceremony === null || ceremonyFile === null
            ? null
            : {
                transcriptFile: path.basename(ceremonyFile),
                transcriptSha256: compliance.ceremony.sha256,
                threshold: compliance.ceremony.transcript.threshold,
                committeeSize: compliance.ceremony.transcript.committeeSize,
                context: compliance.ceremony.transcript.context.toString(),
              },
      },
      contracts: deployedContracts,
      constructorArgs: {
        keystore: [
          addressOf(KEYSTORE_REGISTER_VERIFIER),
          addressOf(KEYSTORE_ROTATE_VERIFIER),
          ksRootWindow.toString(),
        ],
        standbyKeystore: [
          addressOf(KEYSTORE_REGISTER_VERIFIER),
          addressOf(KEYSTORE_ROTATE_VERIFIER),
          ksRootWindow.toString(),
          keystoreAddr,
          seedRoot,
        ],
        timelock: [
          timelockMinDelay.toString(),
          [govSafe],
          [govSafe],
          deployerAddress,
        ],
        verifierRegistry: [
          timelockAddr,
          timelockMinDelay.toString(),
          guardianSafe,
          councilSafe,
          revertingVerifierAddr,
          registryGenesis,
        ],
        bundleExecutor: [darkPoolAddr],
        groupBoard: [],
        complianceRegistry: [
          timelockAddr,
          committeeThreshold.toString(),
          committeeSize.toString(),
        ],
        ...(nox === null
          ? {}
          : {
              noxSandboxImplementation: [],
              noxEntryPoint: [
                recordedCoreContracts.noxRewardPool,
                nox.sandboxImplementation,
              ],
              howlPaymentAdapter: [
                darkPoolAddr,
                recordedCoreContracts.noxEntryPoint,
              ],
            }),
        ...(kage === null ? {} : { kageSettlement: [darkPoolAddr] }),
        exitQueue: [darkPoolAddr, guards.exitQueueDelay.toString()],
        ...(entryPolicyAddr === null
          ? {}
          : {
              assetEntryPolicy: [
                adminTransferDelay.toString(),
                timelockAddr,
                guardianSafe,
                entryPolicy.mode === "allowlist" ? 0 : 1,
              ],
            }),
      },
      contractCodeHashes,
      proxySlots,
      proxyImplementationCodeHashes,
      versions: {
        // Resolved from the loaded config, not restated, so the record shows what was compiled.
        solidity: hardhatConfig.solidity.compilers.map((c) => ({
          version: c.version,
          settings: c.settings,
        })),
        solidityOverrides: Object.fromEntries(
          Object.entries(hardhatConfig.solidity.overrides ?? {}).map(
            ([k, v]) => [k, { version: v.version, settings: v.settings }],
          ),
        ),
        // eslint-disable-next-line @typescript-eslint/no-require-imports
        hardhat: require("hardhat/package.json").version,
        circom: "2.2.3",
      },
      circuitIds: {
        source: CIRCUIT_IDS_SOURCE,
        circuitCount: table.circuitCount,
        ruleBit: table.ruleBit,
        exitMask: table.exitMask.toString(),
      },
      circuitHashes,
      vkHashes,
      openzeppelinManifest,
      nox:
        nox === null || noxStake === null
          ? null
          : {
              feeAssets: nox.feeAssets,
              stakingToken: nox.stakingToken,
              stakingTokenDecimals: Number(stakingDecimals),
              minStake: noxStake.minStake.toString(),
              minStakeFloor: noxStake.minStakeFloor.toString(),
            },
      entryPolicy: {
        mode: entryPolicy.mode,
        contract: entryPolicyAddr,
        caps: Object.fromEntries(
          [...entryPolicy.caps].map(([asset, cap]) => [asset, cap.toString()]),
        ),
      },
      guards: {
        depositCaps: Object.fromEntries(
          [...guards.depositCaps].map(([asset, cap]) => [
            asset,
            cap.toString(),
          ]),
        ),
        outflowLimits: Object.fromEntries(
          [...guards.outflowLimits].map(([asset, l]) => [
            asset,
            { instant: l.instant.toString(), daily: l.daily.toString() },
          ]),
        ),
        exitQueue: exitQueueAddr,
        exitQueueDelaySecs: guards.exitQueueDelay.toString(),
        freezeSafe: guards.freezeSafe,
        freezeTriggers: guards.freezeTriggers,
        freezeSunsetAt:
          freezeSunsetAt === null ? null : freezeSunsetAt.toString(),
        freezeKeyRoot: guards.freezeKeyRoot,
      },
      verifierSlots,
      kage: kageRecord,
    };
  }

  async function writeRecord(latest: boolean): Promise<string> {
    const record = buildRecord(await ethers.provider.getBlockNumber());
    const json = JSON.stringify(record, null, 2);
    if (recordCreated) fs.writeFileSync(deployFile, json);
    else writeNewFile(deployFile, json);
    recordCreated = true;
    if (latest) fs.writeFileSync(latestFile, json);
    return deployFile;
  }

  await writeRecord(true);
  console.log(`Deployment record: ${deployFile}`);
  console.log(`Latest pointer:    ${latestFile}`);
  console.log();

  console.log("DEPLOYMENT COMPLETE");
  console.log(`  Timelock:          ${timelockAddr}`);
  console.log(`  DarkPool:          ${darkPoolAddr}`);
  console.log(`  VerifierRegistry:  ${verifierRegistryAddr}`);
  console.log(`  Keystore:          ${keystoreAddr}`);
  console.log(
    `  Standby keystore:  ${successorAddr} (seeded, set by the governance batch)`,
  );
  console.log(`  BundleExecutor:    ${bundleExecutorAddr}`);
  console.log(`  GroupBoard:        ${groupBoardAddr}`);
  if (nox !== null) {
    console.log(`  NoxRegistry:       ${recordedCoreContracts.noxRegistry}`);
    console.log(`  NoxRewardPool:     ${recordedCoreContracts.noxRewardPool}`);
    console.log(`  NoxEntryPoint:     ${recordedCoreContracts.noxEntryPoint}`);
    console.log(`  Howl Adapter:      ${howlPaymentAdapterAddr}`);
  }
  if (adaptorAddr) console.log(`  UniswapAdaptor:    ${adaptorAddr}`);
  if (kageRecord !== null) {
    console.log(`  KageRegistry:      ${kageRecord.registry}`);
    console.log(`  KageSettlement:    ${kageRecord.settlement}`);
  }
  if (entryPolicyAddr !== null) {
    console.log(`  AssetEntryPolicy:  ${entryPolicyAddr}`);
  }
  console.log();
  console.log(
    `LAUNCH PAUSE (now, before anything else): Guardian Safe ${guardianSafe} calls DarkPool.pause() on ${darkPoolAddr}. ` +
      "Until then the pool admits entries with no policy; the batch below cannot execute without it.",
  );
  console.log(
    `GOVERNANCE BATCH (Gov Safe schedules it on the Timelock now; executes after ${timelockMinDelay}s and opens the pool):`,
  );
  governanceCalls.forEach((call, i) =>
    console.log(`  ${i + 1}. ${call.label}: target ${call.target}`),
  );
  console.log(
    `  operation id ${batch.operationId} (salt ${batch.salt}, predecessor 0)`,
  );
  if (kage !== null && kagePreflight === null) {
    console.log(
      "  Kage module registration is not in this batch: no KAGE_PREFLIGHT_FILE was given. Build it with " +
        "scripts/check-kage-module.ts and three side proofs (scripts/kage-preflight.ts), then schedule it the same way.",
    );
  }
  console.log();

  if (isLocal) {
    console.log("Local ephemeral deployment; no private backup is required.");
  } else {
    console.log("REQUIRED BACKUP - push these to the private backup repo now:");
    console.log(
      `  - ${deployFile} (addresses, proxy slots, circuit hashes, VK hashes, storage manifest, governance batch)`,
    );
    if (ceremonyFile !== null) {
      console.log(
        `  - ${ceremonyFile} (public compliance ceremony transcript; the key's shares stay with the participants)`,
      );
    } else {
      console.log(
        "  - The compliance key was supplied as a public key; its secret shares stay with the compliance committee.",
      );
    }
    console.log();
    console.log("The deployment is not done until the backup is pushed.");
  }

  return {
    deployment: buildRecord(await ethers.provider.getBlockNumber()),
    deployFile,
    ceremonyFile,
  };
}

/**
 * NOX_STACK ("on" or "off"): whether this deployment carries the Nox paid-execution contracts. Required off the
 * local chain, so a public deploy states it; "off" on the local chain when unset.
 */
export function noxStackEnabled(
  local: boolean,
  read: InputReader = envReader,
): boolean {
  const raw = (read("NOX_STACK") ?? "").trim();
  if (raw === "") {
    if (!local) {
      throw new Error(
        'NOX_STACK is required off the local chain: "on" or "off".',
      );
    }
    return false;
  }
  if (raw !== "on" && raw !== "off") {
    throw new Error(`NOX_STACK=${raw} must be "on" or "off".`);
  }
  return raw === "on";
}

/**
 * DarkPool's InitParams, built field by field from the compiled ABI: each `<circuit>Verifier` field takes the
 * genesis verifier of the table's CIRCUIT_<CIRCUIT>, the compliance key proof's verifier among them, and every other
 * field must be named in `named`. A field the table or `named` cannot fill, a plain circuit no field takes, or a named
 * value no field reads is refused.
 */
export function darkPoolInitParams(
  iface: Interface,
  table: CircuitTable,
  values: {
    readonly verifierOf: (
      slot: CircuitSlot & { verifier: VerifierArtifact },
    ) => string;
    readonly named: Readonly<Record<string, unknown>>;
  },
): Record<string, unknown> {
  const fragment = iface.getFunction("initialize");
  const tuple = fragment?.inputs[0];
  if (fragment === null || tuple === undefined || tuple.components === null) {
    throw new Error("DarkPool.initialize takes no InitParams tuple");
  }
  const byField = new Map(
    table.slots
      .filter(
        (s): s is CircuitSlot & { verifier: VerifierArtifact } =>
          s.verifier !== null,
      )
      .map((s) => [initFieldOf(s), s]),
  );
  const params: Record<string, unknown> = {};
  const used = new Set<string>();
  for (const component of tuple.components) {
    const slot = byField.get(component.name);
    if (slot !== undefined) {
      params[component.name] = values.verifierOf(slot);
      byField.delete(component.name);
      continue;
    }
    if (
      component.name.endsWith("Verifier") &&
      !(component.name in values.named)
    ) {
      throw new Error(
        `DarkPool InitParams.${component.name} names no live circuit of ${CIRCUIT_IDS_SOURCE}.`,
      );
    }
    if (!(component.name in values.named)) {
      throw new Error(
        `DarkPool InitParams.${component.name} has no value in this deploy.`,
      );
    }
    params[component.name] = values.named[component.name];
    used.add(component.name);
  }
  if (byField.size > 0) {
    throw new Error(
      `circuit(s) ${[...byField.values()].map((s) => s.constant).join(", ")} have a generated verifier but no ` +
        "DarkPool InitParams field.",
    );
  }
  const unused = Object.keys(values.named).filter((name) => !used.has(name));
  if (unused.length > 0) {
    throw new Error(`DarkPool InitParams has no field ${unused.join(", ")}.`);
  }
  return params;
}

if (require.main === module) {
  deploy()
    .then(() => process.exit(0))
    .catch((error) => {
      console.error(error);
      process.exit(1);
    });
}
