import { Contract, getAddress, Interface, ZeroAddress } from "ethers";
import { DARK_POOL_INTERFACE } from "../abi.js";
import type { PoolConfig } from "./config.js";
import { ClientError } from "./errors.js";
import type { ReadNodes } from "./nodes.js";

const POLICY_ABI = [
  "function ruleOf(address asset) view returns (tuple(bool allowed, bool denied, bool capped, uint128 depositCap, uint128 poolCap))",
  "function capsLifted() view returns (bool)",
  "function mode() view returns (uint8)",
];
const ALLOWLIST_MODE = 0n;
const QUEUE = new Interface([
  "event PayoutBooked(uint256 indexed id, address indexed asset, address indexed recipient, uint256 value, uint256 releaseAt)",
]);
const ERC20_ABI = ["function balanceOf(address) view returns (uint256)"];

/** What the pool takes of a token. */
export interface EntryRoom {
  /** Whether the pool takes the token at all. */
  readonly open: boolean;
  /** The most one deposit may carry; null when it has no cap. */
  readonly perDeposit: bigint | null;
  /** What still fits in the pool; null when it has no cap. */
  readonly inPool: bigint | null;
}

/** What can still leave the pool of a token in the running window. */
export interface OutflowRoom {
  /** Paid at once. */
  readonly instant: bigint;
  /** At once and queued together. */
  readonly total: bigint;
  /** Unix seconds. */
  readonly nextWindowAt: bigint;
}

/** A payout above the instant room: anyone may release it to its recipient from `releaseAt` on. */
export interface QueuedPayout {
  readonly queue: string;
  readonly id: bigint;
  readonly asset: string;
  readonly recipient: string;
  readonly value: bigint;
  /** Unix seconds. */
  readonly releaseAt: bigint;
}

/** The pool's caps and its payout queue, as public facts about a token: no request names the wallet or its payee. */
export class PoolLimits {
  constructor(
    private readonly nodes: ReadNodes,
    private readonly config: PoolConfig,
    private readonly wait: {
      readonly pollMs: number;
      readonly timeoutMs: number;
    },
  ) {}

  #pool<T>(name: string, args: unknown[] = []): Promise<T> {
    return this.nodes.ask(
      name,
      (node) =>
        new Contract(this.config.pool, DARK_POOL_INTERFACE, node).getFunction(
          name,
        )(...args) as Promise<T>,
    );
  }

  async entry(token: string): Promise<EntryRoom> {
    const policy = await this.#pool<string>("assetPolicy");
    if (policy === ZeroAddress)
      return { open: true, perDeposit: null, inPool: null };
    const [rule, lifted, mode, held] = await this.nodes.ask(
      "the pool's deposit caps",
      (node) => {
        const at = new Contract(policy, POLICY_ABI, node);
        const erc20 = new Contract(getAddress(token), ERC20_ABI, node);
        return Promise.all([
          at.getFunction("ruleOf")(token) as Promise<{
            allowed: boolean;
            denied: boolean;
            capped: boolean;
            depositCap: bigint;
            poolCap: bigint;
          }>,
          at.getFunction("capsLifted")() as Promise<boolean>,
          at.getFunction("mode")() as Promise<bigint>,
          erc20.getFunction("balanceOf")(this.config.pool) as Promise<bigint>,
        ]);
      },
    );
    const open = !rule.denied && (mode !== ALLOWLIST_MODE || rule.allowed);
    if (!rule.capped || lifted) return { open, perDeposit: null, inPool: null };
    return {
      open,
      perDeposit: rule.depositCap,
      inPool: rule.poolCap > held ? rule.poolCap - held : 0n,
    };
  }

  async outflow(token: string): Promise<OutflowRoom> {
    const [instant, total, nextWindowAt] = await this.#pool<
      [bigint, bigint, bigint]
    >("outflowRemaining", [token]);
    return { instant, total, nextWindowAt };
  }

  /**
   * The payout a landed withdraw booked in the pool's queue, or null when the pool paid it at once. Read from every row
   * of the pool and the queue in that block; a node that does not show the withdraw yet is asked again, so a late node
   * never reads as "paid".
   */
  async queuedPayout(landed: {
    readonly txHash: string;
    readonly blockNumber: number;
  }): Promise<QueuedPayout | null> {
    const queue = await this.#pool<string>("exitQueue");
    const { txHash, blockNumber } = landed;
    const deadline = Date.now() + this.wait.timeoutMs;
    for (;;) {
      const rows = (
        await this.nodes.ask("the pool's payouts", (node) =>
          node.getLogs({
            address:
              queue === ZeroAddress
                ? [this.config.pool]
                : [this.config.pool, queue],
            fromBlock: blockNumber,
            toBlock: blockNumber,
          }),
        )
      ).filter((l) => l.transactionHash === txHash);
      if (rows.some((l) => l.address === getAddress(this.config.pool))) {
        for (const l of rows) {
          const booked =
            l.address === getAddress(queue) ? QUEUE.parseLog(l) : null;
          if (booked === null) continue;
          const [id, asset, recipient, value, releaseAt] =
            booked.args as unknown as [bigint, string, string, bigint, bigint];
          return { queue, id, asset, recipient, value, releaseAt };
        }
        return null;
      }
      if (Date.now() >= deadline)
        throw new ClientError(
          "NODE_INCOMPLETE",
          `the withdraw landed in transaction ${txHash}, and the node does not show yet whether it was paid at once or queued; look at that transaction`,
          { txHash, block: blockNumber.toString() },
        );
      await new Promise((resolve) => setTimeout(resolve, this.wait.pollMs));
    }
  }
}
