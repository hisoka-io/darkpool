import { getAddress, isAddress } from "ethers";
import { ClientError } from "./errors.js";

/** Where a client reads and writes: one pool deployment on one chain. Public facts only; no key sits here. */
export interface PoolConfig {
  readonly chainId: bigint;
  readonly pool: string;
  /** The keystore the pool was initialised with. A keystore the pool failed over to is found from the pool's logs. */
  readonly keystore: string;
  /** A block at or before both deployments: the first block every log read starts at. */
  readonly startBlock: number;
}

/** The widest block range one `eth_getLogs` call asks for first, unless the caller names another. A node that refuses
 *  it is asked for half, and half again. */
export const DEFAULT_LOG_SPAN = 50_000;

/** The local development chain: the one chain the command line reaches without `--chain-id`. */
export const LOCAL_CHAIN_ID = 31_337n;

/** How many times one action is built, proved and sent when other users' transactions keep moving its state. */
export const RACE_ATTEMPTS = 3;

/** How many times the log is read when its rows do not match the chain: once from the stored rows, then in full. */
export const HISTORY_READS = 3;

/** How far a history source may trail the wallet's own node. One that stands still further back would show an old
 *  balance as today's. */
export const SOURCE_TRAIL_BLOCKS = 5;

/** How long a history source may take before the wallet reads plain logs itself. */
export const SOURCE_TIMEOUT_MS = 60_000;

/** How long after it is built the pool accepts an action, in seconds. */
export const ACTION_LIFETIME_S = 1_800n;

/** Gas above the estimate for a call whose cost moves with other people's notes, in percent. */
export const GAS_MARGIN_PERCENT = 25n;

/** The most blocks an action can take to land: its lifetime at one block a second, far below any chain it runs on. */
export const ACTION_LIFETIME_BLOCKS = 1_800;

function field(where: string, value: unknown): Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value))
    throw new ClientError("CONFIG", `${where} is not an object`, { where });
  return value as Record<string, unknown>;
}

function address(where: string, value: unknown): string {
  if (typeof value !== "string" || !isAddress(value))
    throw new ClientError("CONFIG", `${where} is not an address`, {
      where,
      value: String(value),
    });
  return getAddress(value);
}

function blockNumber(where: string, value: unknown): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0)
    throw new ClientError("CONFIG", `${where} is not a block number`, {
      where,
      value: String(value),
    });
  return value;
}

function chainId(where: string, value: unknown): bigint {
  if (
    (typeof value !== "number" || !Number.isSafeInteger(value)) &&
    (typeof value !== "string" || !/^[0-9]+$/.test(value))
  )
    throw new ClientError("CONFIG", `${where} is not a chain id`, {
      where,
      value: String(value),
    });
  const id = BigInt(value);
  if (id <= 0n)
    throw new ClientError("CONFIG", `${where} must be positive`, { where });
  return id;
}

/**
 * Reads a pool config from either shape: the deployment record `deploy.ts` writes (`meta.chainId`,
 * `meta.startBlock`, `contracts.darkPool`, `contracts.keystore`), or a plain
 * `{ chainId, pool, keystore, startBlock }`.
 */
export function poolConfigFromJson(text: string): PoolConfig {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch (cause) {
    throw new ClientError("CONFIG", "the pool config is not JSON", {}, cause);
  }
  const root = field("pool config", parsed);
  if (root.meta !== undefined && root.contracts !== undefined) {
    const meta = field("meta", root.meta);
    const contracts = field("contracts", root.contracts);
    return {
      chainId: chainId("meta.chainId", meta.chainId),
      pool: address("contracts.darkPool", contracts.darkPool),
      keystore: address("contracts.keystore", contracts.keystore),
      startBlock: blockNumber("meta.startBlock", meta.startBlock),
    };
  }
  return {
    chainId: chainId("chainId", root.chainId),
    pool: address("pool", root.pool),
    keystore: address("keystore", root.keystore),
    startBlock: blockNumber("startBlock", root.startBlock),
  };
}
