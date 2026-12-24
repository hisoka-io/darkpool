import { getAddress, isAddress } from "ethers";
import { HARDHAT_CHAIN_ID } from "../config.js";
import { ClientError } from "./errors.js";

/** Where a client reads and writes: one pool deployment on one chain. Public facts only; no key sits here. */
export interface PoolConfig {
  readonly chainId: bigint;
  readonly pool: string;
  /** The keystore the pool was initialised with. A keystore the pool failed over to is found from the pool's logs. */
  readonly keystore: string;
  /** A block at or before both deployments: the first block every log read starts at. */
  readonly startBlock: number;
  /** The key the pool was initialised with, when the app knows it: notes are encrypted to the pool's key, so a node
   *  that names another one is not believed. A later key counts once every node the wallet reads names it. */
  readonly complianceKey?: { readonly x: bigint; readonly y: bigint };
  /** The pool's payout queue, when the app knows it: a page may send its user there to release a payout. */
  readonly exitQueue?: string;
}

/** The widest block range one `eth_getLogs` call asks for first, unless the caller names another. A node that refuses
 *  it is asked for half, and half again. */
export const DEFAULT_LOG_SPAN = 50_000;

/** The local development chain: the one chain the command line reaches without `--chain-id`. */
export const LOCAL_CHAIN_ID = HARDHAT_CHAIN_ID;

/** How many times one action is built, proved and sent when other users' transactions keep moving its state. */
export const RACE_ATTEMPTS = 3;

/** Gas a transaction the client sends itself gets above its estimate, a quarter plus a fixed part: a transaction that
 *  lands first can move the state the estimate ran on. A checkpoint gets the pool's checkpoint headroom and the gas
 *  of new storage on top. */
export const GAS_MARGIN_DIVISOR = 4n;
export const GAS_MARGIN_FIXED = 50_000n;

/** A fee limit leaves a quarter above the price an exit named: gas moves between the question and the proof. */
export const FEE_ROOM_DIVISOR = 4n;

/** How long `settleAccount` waits for a registration to reach its depth. */
export const SETTLE_TIMEOUT_MS = 3_600_000;

/**
 * How deep a keystore registration must be before the client gives out or pays an address of its account: at or below
 * the node's finalized block, or that many blocks below the head.
 */
export type AccountDepth = "finalized" | number;

/**
 * The finalized block on every chain but the local development chain, whose one node drops no block. Every keystore
 * mutation names the keystore's one root, so a reorganisation that lets any other one land first makes the
 * registration revert, while a deposit or payment to its account names no keystore and still lands. A stranger can
 * then take the slot, and no registration gives that account back. Only a final block rules this out, and how many
 * blocks that takes is the chain's own rule, so the default is no fixed count.
 */
export const defaultAccountDepth = (chainId: bigint): AccountDepth =>
  chainId === LOCAL_CHAIN_ID ? 0 : "finalized";

/** How many times the log is read when its rows do not match the chain: once from the stored rows, then in full. */
export const HISTORY_READS = 3;

/** How far a history source may trail the wallet's own node. One that stands still further back would show an old
 *  balance as today's. */
export const SOURCE_TRAIL_BLOCKS = 5;

/** How long a history source may take before the wallet reads plain logs itself. */
export const SOURCE_TIMEOUT_MS = 60_000;

/** How long after it is built the pool accepts an action, in seconds. */
export const ACTION_LIFETIME_S = 1_800n;

/** How far the chain has to be past an action's expiry before it counts as gone, in seconds: a replaced block or two can
 *  still land it. */
export const EXPIRY_MARGIN_S = 60n;

/** An action's expiry is public and is rounded up to this grid, in seconds: the exact second would name the block it was
 *  built on, and so the connection that asked for that block. */
export const EXPIRY_GRID_S = 300n;

/** How far the chain's time may stand from the device's before the chain's is used for an expiry, in seconds. */
export const CLOCK_DRIFT_S = 60n;

/** Stored rows end on this grid, in blocks: the next session starts where every other wallet of that time starts. */
export const STORED_GRID = 1_000;

/** A landed action is looked for from this many blocks before it was built, and watched for as many after it landed:
 *  the chain can replace its newest blocks. */
export const REORG_BLOCKS = 64;

/** Reads that go on after an action was seen, so that the last one does not mark the block it landed in. */
export const LOOKS_AFTER = 3;

/** How long the public account's own node may take over one request. */
export const OWN_NODE_TIMEOUT_MS = 30_000;

/** How long a file of older rows may take before the wallet reads the chain alone. */
export const ROWS_TIMEOUT_MS = 15_000;

/** Reads of a head that trails before the other node is asked. */
export const TRAILING_READS = 5;

/** Blocks after which an action has expired whatever the device's clock says: its lifetime, the grid and the margin at 12
 *  seconds each. */
export const ACTION_LIFETIME_BLOCKS = 190;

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
