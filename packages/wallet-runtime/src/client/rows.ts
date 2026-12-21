import type { PaymentAttemptStore } from "@hisoka/wallets/keys";
import type {
  DepositCounterPersistence,
  DepositLaneState,
} from "@hisoka/wallets/state";
import type { PoolStatement } from "../submit/poolCall.js";
import type { PoolCall } from "../submit/ports.js";
import type { RuntimeStore } from "../store/runtimeStore.js";

/** An action handed to the chain whose result the wallet has not seen yet. */
export interface OpenAction {
  readonly action: PoolStatement;
  /** The call exactly as it was sent, so it can be sent again without paying twice. */
  readonly call: PoolCall;
  /** The leaves it inserts: once one shows in the pool's log, it landed. */
  readonly leaves: readonly bigint[];
  /** The last block time the pool accepts it at. */
  readonly expiry: bigint;
  readonly txHash: string | null;
  /** Whether it went through the relayer and anyone may land it, or only this wallet's account can. */
  readonly relayed: boolean;
  /** The first block it can be in. */
  readonly fromBlock: number;
  /** Whether it only moves notes inside the wallet and pays nobody. */
  readonly internal: boolean;
}

const bigintOrNull = (v: string | null): bigint | null =>
  v === null ? null : BigInt(v);

/**
 * What a wallet has to remember that the chain cannot tell it: the addresses it gave out, the payments it built, its
 * deposit counters and the action in flight. The store under it seals every row.
 */
export class WalletRows {
  constructor(private readonly store: RuntimeStore) {}

  /** The lowest address index never given to a payer. Index 0 is the wallet's own. */
  async nextGiven(): Promise<bigint> {
    return BigInt((await this.store.get("addresses.next")) ?? "1");
  }

  async gaveOut(d: bigint): Promise<void> {
    await this.store.set("addresses.next", (d + 1n).toString());
  }

  /** The last leaf that existed when this store was made: payments built before it are not in it. Written once, with
   *  `throughLeaf`, and never moved. */
  async lostThrough(throughLeaf: bigint): Promise<bigint> {
    const held = await this.store.get("tries.lostThrough");
    if (held !== null) return BigInt(held);
    await this.store.set("tries.lostThrough", throughLeaf.toString());
    return throughLeaf;
  }

  readonly attempts: PaymentAttemptStore = {
    recordOnce: async (key, memo) => {
      const row = `try.${key}`;
      const held = await this.store.get(row);
      if (held !== null) {
        const [a, b] = JSON.parse(held) as [string, string];
        return [BigInt(a), BigInt(b)];
      }
      await this.store.set(
        row,
        JSON.stringify([memo[0].toString(), memo[1].toString()]),
      );
      return [memo[0], memo[1]];
    },
  };

  /** This store's one deposit lane: `pick` chooses it the first time. */
  async depositLane(pick: () => bigint): Promise<bigint> {
    const held = await this.store.get("deposits.lane");
    if (held !== null) return BigInt(held);
    const lane = pick();
    await this.store.set("deposits.lane", lane.toString());
    return lane;
  }

  /** One tab holds the wallet, so a read followed by a write is not raced. */
  readonly counters: DepositCounterPersistence = {
    read: async (lane) => {
      const held = await this.store.get(`deposits.counters.${lane}`);
      if (held === null) return null;
      const s = JSON.parse(held) as {
        kind: DepositLaneState["kind"];
        next: string;
        landedHigh: string | null;
      };
      return {
        kind: s.kind,
        next: BigInt(s.next),
        landedHigh: bigintOrNull(s.landedHigh),
      };
    },
    compareAndSet: async (lane, expected, next) => {
      const now = await this.counters.read(lane);
      if (
        now?.kind !== expected?.kind ||
        now?.next !== expected?.next ||
        now?.landedHigh !== expected?.landedHigh
      )
        return false;
      await this.store.set(
        `deposits.counters.${lane}`,
        JSON.stringify({
          kind: next.kind,
          next: next.next.toString(),
          landedHigh: next.landedHigh?.toString() ?? null,
        }),
      );
      return true;
    },
  };

  /** The last block an action of this wallet landed in: a new session reads at least to it. */
  async landedThrough(): Promise<number> {
    return Number((await this.store.get("landed.through")) ?? "0");
  }

  async landedIn(block: number): Promise<void> {
    if (block > (await this.landedThrough()))
      await this.store.set("landed.through", block.toString());
  }

  async openAction(): Promise<OpenAction | null> {
    const held = await this.store.get("action");
    if (held === null) return null;
    const a = JSON.parse(held) as Omit<OpenAction, "leaves" | "expiry"> & {
      leaves: string[];
      expiry: string;
    };
    return {
      ...a,
      leaves: a.leaves.map((l) => BigInt(l)),
      expiry: BigInt(a.expiry),
    };
  }

  async saveAction(a: OpenAction): Promise<void> {
    await this.store.set(
      "action",
      JSON.stringify({
        action: a.action,
        call: { to: a.call.to, data: a.call.data },
        leaves: a.leaves.map(String),
        expiry: a.expiry.toString(),
        txHash: a.txHash,
        relayed: a.relayed,
        fromBlock: a.fromBlock,
        internal: a.internal,
      }),
    );
  }

  async clearAction(): Promise<void> {
    await this.store.setMany([["action", null]]);
  }
}
