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

/** The widest block range one `eth_getLogs` call asks for, unless the caller names another (public providers cap
 *  their ranges, some well below this). */
export const DEFAULT_LOG_SPAN = 1_000;

/** The local development chain: the one chain the command line reaches without `--chain-id`. */
export const LOCAL_CHAIN_ID = 31_337n;

/** How many times one action is built, proved and sent when other users' transactions keep moving its state. */
export const RACE_ATTEMPTS = 3;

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
