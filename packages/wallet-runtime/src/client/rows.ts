import type { PaymentAttemptStore } from "@hisoka/wallets/keys";
import type {
  DepositCounterPersistence,
  DepositLaneState,
} from "@hisoka/wallets/state";
import type { PendingExecution } from "../submit/paid.js";
import type { PoolStatement } from "../submit/poolCall.js";
import type { PoolCall } from "../submit/ports.js";
import type { RuntimeStore } from "../store/runtimeStore.js";

/** A payout above what the pool pays at once: anyone may release it to its recipient from `releaseAt` on. */
export interface QueuedPayout {
  readonly queue: string;
  readonly id: bigint;
  readonly asset: string;
  readonly recipient: string;
  readonly value: bigint;
  /** Unix seconds. */
  readonly releaseAt: bigint;
}

/** Where an action landed. */
export interface Landing {
  /** Null when no node names the transaction any more. */
  readonly txHash: string | null;
  readonly blockNumber: number;
  /** The payout a withdraw booked, null when it was paid at once, and `unknown` when that could not be read. */
  readonly payout: QueuedPayout | null | "unknown";
  /** What a note of the wallet paid the exit that landed it: 0 when somebody else paid. Absent for an action that
   *  offered no fee. */
  readonly fee?: bigint;
}

/** The fee an action offers whoever lands it, from another note of the wallet. The same on every try, so no two of them
 *  can both be paid. */
export interface FeePayment {
  /** The leaf index of the note that pays. */
  readonly leaf: bigint;
  /** That note as its spend names it. Once another action spent it this payment is over, and the call is not: whoever
   *  saw it can land it for a fee of their own. */
  readonly nullifier: bigint;
  /** The most the user agreed to. */
  readonly maxFee: bigint;
  /** 32 random bytes each, as hex. */
  readonly salt: string;
  readonly paymentId: string;
  /** Every fee proven so far with the change leaf its payment inserts, which tells the one that was paid. */
  readonly quotes: readonly { readonly fee: bigint; readonly change: bigint }[];
  /** The execution of the last try whose result stayed open. It may settle until its `validUntil`. */
  readonly pending: PendingExecution | null;
}

/** An action handed to the chain. */
export interface OpenAction {
  readonly action: PoolStatement;
  /** The call exactly as it was sent. */
  readonly call: PoolCall;
  /** The leaves it inserts, all of them in one transaction. */
  readonly leaves: readonly bigint[];
  /** The nullifiers it spends, without the one of a note that pays a fee: once another action spent one, this one can
   *  never land. */
  readonly nullifiers: readonly bigint[];
  /** The leaf indexes of the notes it spends, without the one that pays a fee. */
  readonly spends: readonly bigint[];
  /** Where a withdraw pays: two withdraws of one note can insert the same leaf. */
  readonly recipient: string | null;
  /** The deposit counter it took, free again once it can no longer land. */
  readonly reserved: { readonly lane: bigint; readonly counter: bigint } | null;
  /** Whether the account's approval let the pool take a deposit once and no more, when it was made. */
  readonly takenOnce: boolean;
  /** The last block time the pool accepts it at. */
  readonly expiry: bigint;
  readonly txHash: string | null;
  /** Whether it went through the relayer and anyone may land it, or only this wallet's account can. */
  readonly relayed: boolean;
  /** The first block it can be in. */
  readonly fromBlock: number;
  /** The block a history source showed its notes unspent at; absent when the pool's plain logs did. */
  readonly unspentAt?: number;
  /** Whether it only moves notes inside the wallet and pays nobody. */
  readonly internal: boolean;
  /** `open`: its result is not known. `refused`: the relayer said it was not sent, which only its word vouches for, or
   *  the note that was to pay its fee is gone; it may still land, and a repeat takes its notes first.
   *  `landed`: seen on chain, and watched until the block is old. */
  readonly state: "open" | "refused" | "landed";
  /** The block it landed in. */
  readonly landedAt: number | null;
  /** Set when an exit lands it for a fee; its call then names the payment adapter as the only sender. */
  readonly fee?: FeePayment;
}

/** A result the user has not been told. */
export interface News {
  readonly action: OpenAction;
  /** Null: it expired and can no longer land. */
  readonly landing: Landing | null;
}

/** Numbers as text, and back by the field that holds them. */
const BIG = new Set([
  "expiry",
  "lane",
  "counter",
  "id",
  "value",
  "releaseAt",
  "leaf",
  "nullifier",
  "maxFee",
  "fee",
  "change",
  "validUntil",
]);
const BIGS = new Set(["leaves", "nullifiers", "spends"]);
const toText = (value: unknown): string =>
  JSON.stringify(value, (_, v: unknown) =>
    typeof v === "bigint" ? v.toString() : v,
  );
const fromText = (text: string): unknown =>
  JSON.parse(text, (key, v: unknown) => {
    if (BIG.has(key) && typeof v === "string") return BigInt(v);
    return BIGS.has(key) ? (v as string[]).map(BigInt) : v;
  });

const same = (a: OpenAction, b: OpenAction): boolean =>
  a.call.data === b.call.data;

const bigintOrNull = (v: string | null): bigint | null =>
  v === null ? null : BigInt(v);

/**
 * What a wallet has to remember that the chain cannot tell it: the addresses it gave out, the payments it built, its
 * deposit counters, the actions in flight and the results nobody has seen. The store under it seals every row. One tab
 * holds the wallet, and a change that reads before it writes takes its turn here.
 */
export class WalletRows {
  #turn: Promise<unknown> = Promise.resolve();

  constructor(private readonly store: RuntimeStore) {}

  #inTurn<T>(change: () => Promise<T>): Promise<T> {
    const run = this.#turn.then(change);
    this.#turn = run.catch(() => undefined);
    return run;
  }

  /** The lowest address index this store never gave to a payer, or null before the first. Index 0 is the wallet's own. */
  async nextGiven(): Promise<bigint | null> {
    return bigintOrNull(await this.store.get("addresses.next"));
  }

  async gaveOut(d: bigint): Promise<void> {
    await this.store.set("addresses.next", (d + 1n).toString());
  }

  /** The address notes were last gathered at. */
  async gatheredAt(): Promise<bigint | null> {
    return bigintOrNull(await this.store.get("addresses.gather"));
  }

  gatherAt(d: bigint): Promise<void> {
    return this.store.set("addresses.gather", d.toString());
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

  /** The notes the pool's plain logs held apart when they were last read. */
  async heldApart(): Promise<ReadonlySet<string>> {
    const held = await this.store.get("notes.heldApart");
    return new Set(held === null ? [] : (JSON.parse(held) as string[]));
  }

  async holdApart(notes: readonly string[]): Promise<void> {
    const now = notes.length === 0 ? null : JSON.stringify(notes);
    if ((await this.store.get("notes.heldApart")) !== now)
      await this.store.setMany([["notes.heldApart", now]]);
  }

  /** This store's one deposit lane: `pick` chooses it the first time. */
  async depositLane(pick: () => Promise<bigint>): Promise<bigint> {
    const held = await this.store.get("deposits.lane");
    if (held !== null) return BigInt(held);
    const lane = await pick();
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

  async #list<T>(row: "actions" | "news"): Promise<T[]> {
    const held = await this.store.get(row);
    return held === null ? [] : (fromText(held) as T[]);
  }

  /** Every action that may still land, or landed a short while ago, oldest first. */
  actions(): Promise<OpenAction[]> {
    return this.#list<OpenAction>("actions");
  }

  /** The action whose result is not known; the wallet starts nothing while there is one. */
  async openAction(): Promise<OpenAction | null> {
    return (await this.actions()).find((a) => a.state === "open") ?? null;
  }

  #change(
    change: (actions: OpenAction[]) => {
      actions: OpenAction[];
      news?: readonly News[];
    },
  ): Promise<void> {
    return this.#inTurn(async () => {
      const { actions, news = [] } = change(await this.actions());
      await this.store.setMany([
        ["actions", actions.length === 0 ? null : toText(actions)],
        ...(news.length === 0
          ? []
          : ([
              ["news", toText([...(await this.#list<News>("news")), ...news])],
            ] as const)),
      ]);
    });
  }

  /** Adds `action`, or puts it in place of itself. */
  save(action: OpenAction): Promise<void> {
    return this.#change((held) => ({
      actions: [...held.filter((a) => !same(a, action)), action],
    }));
  }

  /** Changes `action` where it is still held; an action settled in the meantime stays settled. */
  update(
    action: Pick<OpenAction, "call">,
    fields: Partial<OpenAction>,
  ): Promise<void> {
    return this.#change((held) => ({
      actions: held.map((a) =>
        a.call.data === action.call.data ? { ...a, ...fields } : a,
      ),
    }));
  }

  /** Takes an open action as refused; one settled in the meantime stays settled. */
  refuse(action: OpenAction): Promise<void> {
    return this.#change((held) => ({
      actions: held.map((a) =>
        same(a, action) && a.state === "open" ? { ...a, state: "refused" } : a,
      ),
    }));
  }

  drop(action: OpenAction): Promise<void> {
    return this.#change((held) => ({
      actions: held.filter((a) => !same(a, action)),
    }));
  }

  /** The chain took back the block `action` was in: it is open again, and that it landed is no news any more. */
  reopen(action: OpenAction): Promise<void> {
    return this.#inTurn(async () => {
      const actions = (await this.actions()).map((a) =>
        same(a, action) ? { ...a, state: "open", landedAt: null } : a,
      );
      const news = (await this.news()).filter((n) => !same(n.action, action));
      await this.store.setMany([
        ["actions", toText(actions)],
        ["news", news.length === 0 ? null : toText(news)],
      ]);
    });
  }

  /** Records what became of an open action, once: its row and the news of it change together. Once it landed, every
   *  other call that spends one of its notes is dead and goes with it. False when it was settled before. */
  async settle(action: OpenAction, landing: Landing | null): Promise<boolean> {
    let settled = false;
    await this.#change((held) => {
      const open = held.find((a) => same(a, action));
      if (open === undefined || open.state === "landed")
        return { actions: held };
      settled = true;
      const rest = held.filter(
        (a) =>
          a !== open &&
          (landing === null ||
            a.state === "landed" ||
            !a.nullifiers.some((n) => open.nullifiers.includes(n))),
      );
      return {
        actions:
          landing === null
            ? rest
            : [
                ...rest,
                { ...open, state: "landed", landedAt: landing.blockNumber },
              ],
        // A refusal was told as "nothing was sent": that it stayed so is no news.
        news:
          landing === null && open.state === "refused"
            ? []
            : [{ action: open, landing }],
      };
    });
    return settled;
  }

  /** The results nobody has been told, oldest first. */
  news(): Promise<News[]> {
    return this.#list<News>("news");
  }

  /** Forgets news the user has now been told. */
  told(news: readonly News[]): Promise<void> {
    return this.#inTurn(async () => {
      const left = (await this.news()).filter(
        (n) => !news.some((t) => same(t.action, n.action)),
      );
      await this.store.setMany([
        ["news", left.length === 0 ? null : toText(left)],
      ]);
    });
  }

  /** Gives back a deposit counter whose deposit can never land, when no later one was taken. */
  async free(reserved: OpenAction["reserved"]): Promise<void> {
    if (reserved === null) return;
    const { lane, counter } = reserved;
    const held = await this.counters.read(lane);
    if (held !== null && held.next === counter + 1n)
      await this.counters.compareAndSet(lane, held, { ...held, next: counter });
  }
}
