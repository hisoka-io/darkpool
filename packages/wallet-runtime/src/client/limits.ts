import { Contract, getAddress, ZeroAddress } from "ethers";
import { DARK_POOL_INTERFACE } from "../abi.js";
import type { PoolConfig } from "./config.js";
import type { ReadNodes } from "./nodes.js";

const POLICY_ABI = [
  "function ruleOf(address asset) view returns (tuple(bool allowed, bool denied, bool capped, uint128 depositCap, uint128 poolCap))",
  "function capsLifted() view returns (bool)",
  "function mode() view returns (uint8)",
];
const ALLOWLIST_MODE = 0n;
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

/** The pool's caps and its payout queue: public facts, and no request names the wallet or its payee. */
export class PoolLimits {
  #queue: string | null = null;

  constructor(
    private readonly nodes: ReadNodes,
    private readonly config: PoolConfig,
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

  /** The room for every one of `tokens`, in and out. Read in full before any call, whichever it is, so what is asked
   *  does not tell the node what is about to be sent. */
  async rooms(
    tokens: readonly string[],
  ): Promise<
    ReadonlyMap<
      string,
      { readonly entry: EntryRoom; readonly out: OutflowRoom }
    >
  > {
    return new Map(
      await Promise.all(
        tokens.map(async (token) => {
          const [entry, out] = await Promise.all([
            this.entry(token),
            this.outflow(token),
          ]);
          return [token, { entry, out }] as const;
        }),
      ),
    );
  }

  /** The queue the pool books payouts in: the app's when it names one, else the pool's own word, asked again while it
   *  has none. */
  async exitQueue(): Promise<string> {
    const { exitQueue } = this.config;
    if (exitQueue !== undefined) return getAddress(exitQueue);
    if (this.#queue === null) {
      const queue = await this.#pool<string>("exitQueue");
      if (queue === ZeroAddress) return queue;
      this.#queue = queue;
    }
    return this.#queue;
  }
}
