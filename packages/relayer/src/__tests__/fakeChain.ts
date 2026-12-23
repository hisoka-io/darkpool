import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  type BoundContext,
  DARK_POOL_INTERFACE,
  type JsonRpc,
  POOL_STATEMENTS,
  type PoolStatement,
} from "@hisoka/wallet-runtime";
import {
  getAddress,
  Interface,
  parseEther,
  Transaction,
  Wallet,
  ZeroAddress,
  ZeroHash,
} from "ethers";
import type { RelayerConfig } from "../config.js";
import { Relayer, type RelayerDeps } from "../relayer.js";
import { RpcError } from "../rpc.js";
import { Store } from "../store.js";

export const POOL = "0x17621323035148285F78638da2E28312f92D6250";
export const TOKEN = getAddress(`0x${"70".repeat(20)}`);
export const ALICE = getAddress(`0x${"a1".repeat(20)}`);
export const BOB = getAddress(`0x${"b0".repeat(20)}`);
export const GWEI = 1_000_000_000n;
export const HOUR = 3_600_000;
export const DAY = 24 * HOUR;
export const DRIP = {
  token: TOKEN,
  tokenAmount: 100_000_000n,
  wei: parseEther("0.0002"),
  maxWei: parseEther("0.001"),
  perDay: 50,
  keepWei: parseEther("0.005"),
};

const ERC20 = new Interface([
  "function balanceOf(address) view returns (uint256)",
  "function transfer(address,uint256) returns (bool)",
]);
const hex = (n: bigint | number) => `0x${n.toString(16)}`;
export const word = (n: number) => `0x${n.toString(16).padStart(64, "0")}`;

export interface CallParts {
  readonly nullifiers?: readonly number[];
  readonly length?: number;
  readonly proof?: string;
  readonly context?: Partial<BoundContext>;
}

/** Call data for one pool action whose nullifiers are the small numbers given. */
export function poolData(
  statement: PoolStatement,
  { nullifiers = [], length, proof = "0x1234", context }: CallParts = {},
): string {
  const layout = POOL_STATEMENTS[statement];
  const words = Array.from({ length: length ?? layout.length }, (_, i) =>
    word(1_000 + i),
  );
  nullifiers.forEach((n, i) => (words[layout.nullifiers[i]!] = word(n)));
  return DARK_POOL_INTERFACE.encodeFunctionData(layout.entrypoint, [
    proof,
    words,
    { submitter: ZeroAddress, expiry: 0n, record: [0n, 0n], ...context },
    ...(statement === "withdraw" ? [ZeroHash] : []),
  ]);
}

export const withdraw = (nullifier: number, parts: CallParts = {}) => ({
  to: POOL,
  data: poolData("withdraw", { ...parts, nullifiers: [nullifier] }),
});

export const CHECKPOINT = {
  to: POOL,
  data: DARK_POOL_INTERFACE.encodeFunctionData("checkpoint"),
};

/** A Sepolia-shaped chain in memory: it answers the relayer's reads and mines only when told to. */
export class FakeChain {
  time = Date.UTC(2026, 11, 22);
  baseFee = GWEI / 100n;
  tip = 10_000_000n;
  leaves = 4n;
  saved = 4n;
  block = 100;
  /** What every simulation reverts with: a pool error's name, or raw revert data. */
  poolError: string | null = null;
  /** Every read fails, as when no server answers. */
  down = false;
  /** Every server turns a transaction away with this. */
  refuses: Error | null = null;
  /** The node counts mined transactions only, as one behind a load balancer may. */
  lags = false;
  /** The servers show no receipt, though nonces move on. */
  hide = false;
  /** Simulations wait for this. */
  gate: Promise<void> = Promise.resolve();
  gas = 500_000;
  /** What each half of a gift costs. */
  giftGas = 207_391;
  onBroadcast: (raw: string) => void = () => undefined;

  readonly wei = new Map<string, bigint>();
  readonly units = new Map<string, bigint>();
  readonly code = new Map<string, string>();
  readonly asked: string[] = [];
  /** Every transaction the servers took, repeats included. */
  readonly taken: Transaction[] = [];
  readonly #receipts = new Map<string, unknown>();
  #mined = 0;

  /** One transaction a nonce: a later one took the place of the one before. */
  get waiting(): Transaction[] {
    const last = new Map(this.taken.map((tx) => [tx.nonce, tx]));
    return [...last.values()].filter((tx) => !this.#receipts.has(tx.hash!));
  }

  readonly rpc: JsonRpc = async (method, params) => {
    this.asked.push(method);
    if (this.down) throw new Error("fetch failed");
    const [first] = params as [any];
    switch (method) {
      case "eth_getBlockByNumber":
        return { baseFeePerGas: hex(this.baseFee) };
      case "eth_gasPrice":
        return hex(this.baseFee);
      case "eth_maxPriorityFeePerGas":
        return hex(this.tip);
      case "eth_getBalance":
        return hex(this.wei.get(first) ?? 0n);
      case "eth_getTransactionCount":
        return hex(
          this.#mined +
            (this.lags || params[1] === "latest" ? 0 : this.waiting.length),
        );
      case "eth_getCode":
        return this.code.get(first) ?? "0x";
      case "eth_getTransactionReceipt":
        return this.hide ? null : (this.#receipts.get(first) ?? null);
      case "eth_estimateGas":
        return hex(first.to === POOL ? this.gas : this.giftGas);
      case "eth_call":
        return this.#call(first.to, first.data);
      default:
        throw new Error(`the fake chain has no ${method}`);
    }
  };

  readonly broadcast = async (raw: string): Promise<void> => {
    this.onBroadcast(raw);
    await Promise.resolve();
    if (this.refuses !== null) throw this.refuses;
    this.taken.push(Transaction.from(raw));
  };

  /** Puts every waiting transaction in one block. */
  mine(status: "0x1" | "0x0" = "0x1", gasUsed = 400_000n): void {
    this.block += 1;
    for (const tx of this.waiting) {
      this.#mined += 1;
      this.#receipts.set(tx.hash!, {
        status,
        blockNumber: hex(this.block),
        gasUsed: hex(gasUsed),
        effectiveGasPrice: hex(this.baseFee),
      });
      if (status === "0x0") continue;
      if (tx.data === CHECKPOINT.data) this.saved = this.leaves;
      if (tx.value > 0n) this.#give(this.wei, tx.to!, tx.value);
      if (tx.to === TOKEN) {
        const [to, amount] = ERC20.decodeFunctionData("transfer", tx.data);
        this.#give(this.units, to, amount);
      }
    }
  }

  /** Drops the last block and what was in it. */
  dropBlock(): void {
    for (const [hash, receipt] of this.#receipts)
      if (
        (receipt as { blockNumber: string }).blockNumber === hex(this.block)
      ) {
        this.#receipts.delete(hash);
        this.#mined -= 1;
      }
    this.block -= 1;
  }

  #give(purse: Map<string, bigint>, to: string, amount: bigint): void {
    purse.set(to, (purse.get(to) ?? 0n) + amount);
  }

  async #call(to: string, data: string): Promise<string> {
    if (to === TOKEN) {
      const [owner] = ERC20.decodeFunctionData("balanceOf", data);
      return word(Number(this.units.get(owner) ?? 0n));
    }
    const answer = (name: string, values: unknown[]) =>
      DARK_POOL_INTERFACE.encodeFunctionResult(name, values);
    const { name } = DARK_POOL_INTERFACE.getFunction(data.slice(0, 10))!;
    if (name === "getNextLeafIndex") return answer(name, [this.leaves]);
    if (name === "latestCheckpoint")
      return answer(name, [ZeroHash, this.saved, 0n]);
    await this.gate;
    if (this.poolError !== null)
      throw new RpcError(
        3,
        "execution reverted",
        this.poolError.startsWith("0x")
          ? this.poolError
          : DARK_POOL_INTERFACE.encodeErrorResult(this.poolError, []),
      );
    return "0x";
  }
}

const dirs: string[] = [];

export function tempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "relayer-test-"));
  dirs.push(dir);
  return dir;
}

export function removeTempDirs(): void {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true });
}

/** A funded relayer on a fake chain; `restart` opens a second one on the same folder. */
export function setUp(
  settings: Partial<RelayerConfig> = {},
  deps: Partial<RelayerDeps> = {},
) {
  const chain = new FakeChain();
  const wallet = new Wallet(`0x${"11".repeat(32)}`);
  chain.wei.set(wallet.address, parseEther("1"));
  chain.units.set(wallet.address, 10_000_000_000n);
  const config: RelayerConfig = {
    chainId: 11_155_111n,
    rpcUrls: [],
    pool: POOL,
    host: "127.0.0.1",
    port: 0,
    stateDir: tempDir(),
    maxGasPriceWei: GWEI,
    maxWeiPerDay: parseEther("0.01"),
    maxSpendsPerHour: 60,
    drip: DRIP,
    ...settings,
  };
  const logs: Readonly<Record<string, string | number>>[] = [];
  const restart = (changed: Partial<RelayerDeps> = {}) => {
    const store = new Store(config.stateDir);
    const relayer = new Relayer({
      config,
      wallet,
      store,
      rpc: chain.rpc,
      broadcast: (raw) => chain.broadcast(raw),
      now: () => chain.time,
      log: (event) => logs.push(event),
      ...deps,
      ...changed,
    });
    return { store, relayer };
  };
  return {
    chain,
    config,
    wallet,
    logs,
    restart,
    stateFile: () => readFileSync(join(config.stateDir, "state.json"), "utf8"),
    ...restart(),
  };
}
