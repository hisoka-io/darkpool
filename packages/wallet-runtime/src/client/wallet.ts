import { formatUnits, getAddress, isAddress, ZeroAddress } from "ethers";
import {
  AddressDecodeError,
  decodeAddress,
  encodeAddress,
  type PaymentAddress,
} from "@hisoka/wallets/keys";
import { assetId } from "@hisoka/wallets/note";
import { ComplianceKeyRing } from "@hisoka/wallets/state";
import {
  type PlannableNote,
  plannableAddress,
  PlanError,
  spendableBalance,
} from "@hisoka/wallets/tx";
import {
  type AccountSigner,
  type ClientDeps,
  type ClientProgress,
  type ClientState,
  HowlClient,
  type LandedAction,
  stillOpen,
} from "./client.js";
import { ClientError } from "./errors.js";
import type { QueuedPayout } from "./limits.js";
import { nextStep } from "./nextStep.js";
import type { OpenAction } from "./rows.js";

/** A token the pool takes, as a page shows it. */
export interface WalletToken {
  readonly symbol: string;
  readonly address: string;
  readonly decimals: number;
}

export interface TokenBalance extends WalletToken {
  /** Everything the wallet holds of it, in the token's smallest unit. */
  readonly total: bigint;
  /** The most that leaves in one transaction. Above it the wallet merges notes first, one transaction each. */
  readonly inOneTransaction: bigint;
}

export interface WalletBalance {
  readonly block: number;
  readonly tokens: readonly TokenBalance[];
  /** Who served the pool's rows, and why the private source did not when it was asked. */
  readonly servedBy: ClientState["servedBy"];
  readonly servedReason?: string;
}

export interface Sent {
  readonly txHash: string;
  /** How many transactions it took: approvals, saved roots and merges included. */
  readonly transactions: number;
}

export type CashedOut = Sent &
  (
    | { readonly status: "paid" }
    | {
        readonly status: "queued";
        /** From then on anyone may release it to its recipient: `release(id)` on `queue`. */
        readonly until: Date;
        readonly payout: QueuedPayout;
      }
  );

/** The call an action in flight belongs to; `prepare` for a step that only moves notes inside the wallet. */
export type ActionCall = "shield" | "pay" | "cashOut" | "prepare";

/** An action whose result was still open when it was last looked at. `landed` and `expired` are told once. */
export type PendingAction = {
  readonly call: ActionCall;
  /** Null when the wallet never learned it. */
  readonly txHash: string | null;
} & (
  | {
      readonly status: "waiting";
      /** The pool refuses it after this time, so it lands by then or not at all. */
      readonly expiresAt: Date;
    }
  | { readonly status: "landed"; readonly payout: QueuedPayout | null }
  | { readonly status: "expired" }
);

export type WalletProgress =
  | ClientProgress
  | {
      /** A transaction the wallet needs before the one asked for. `restored`: the wallet was opened from its phrase
       *  and splits a note once before it pays from it. `merging`: two notes become one. `gathering`: a note moves to
       *  the wallet's own address so it can be merged. */
      readonly step: "preparing";
      readonly why: "restored" | "merging" | "gathering";
    };

/**
 * The calls a page makes, the same for the wallet and for its stand-in (`@hisoka/wallet-runtime/fake`). Amounts are in
 * the token's smallest unit; a token is named by its symbol or its address. Every call that sends rejects with a
 * `ClientError` whose `code` says what happened.
 */
export interface WalletCalls {
  readonly tokens: readonly WalletToken[];
  /** The connected public account, or null. */
  readonly account: string | null;
  /** Who sends `pay` and `cashOut`. */
  readonly spendsBy: "wallet" | "relayer";
  /** Names the public account that shields and, without a relayer, sends everything else; null disconnects it. */
  connect(signer: AccountSigner | null): Promise<void>;
  /** A payment address never given out before. */
  newAddress(): Promise<string>;
  balance(): Promise<WalletBalance>;
  /** Moves `amount` from the public account into the wallet. */
  shield(token: string, amount: bigint): Promise<Sent>;
  /** Pays `amount` to a payment address. */
  pay(token: string, amount: bigint, to: string): Promise<Sent>;
  /** Pays `amount` out of the pool to a public address. */
  cashOut(token: string, amount: bigint, to: string): Promise<CashedOut>;
  /** What became of the last action, when the wallet did not see its result: null when nothing is open. */
  pending(): Promise<PendingAction | null>;
  /** Sends the waiting action again, word for word, from the public account: the way out when a relayer is away. */
  sendPending(): Promise<Sent>;
}

/** The most steps the wallet takes to prepare one payment. */
const MAX_PREPARING = 12;
/** The progress steps that hand a transaction over. */
const SENDS: ReadonlySet<WalletProgress["step"]> = new Set([
  "saving-root",
  "approving",
  "sending",
]);
const NO_MEMO: [bigint, bigint] = [0n, 0n];
const UINT128 = 1n << 128n;

const callOf = (open: OpenAction): ActionCall =>
  open.internal
    ? "prepare"
    : open.action === "deposit"
      ? "shield"
      : open.action === "withdraw"
        ? "cashOut"
        : "pay";

const NOUN: Record<ActionCall, string> = {
  shield: "deposit",
  pay: "payment",
  cashOut: "cash out",
  prepare: "transaction",
};

const date = (unix: bigint): Date => new Date(Number(unix) * 1000);

export interface WalletDeps extends Omit<ClientDeps, "progress"> {
  readonly tokens: readonly WalletToken[];
  readonly progress?: (at: WalletProgress) => void;
}

/** `HowlClient` by amount: it picks the notes, merges them when one does not cover, and reads the pool's limits before
 *  it proves anything. */
export class HowlWallet implements WalletCalls {
  #running: string | null = null;
  /** The transactions the running call has sent. */
  #sent = 0;

  private constructor(
    /** The calls by note, for what these calls leave out. */
    readonly client: HowlClient,
    readonly tokens: readonly WalletToken[],
    private readonly chainId: bigint,
    private readonly pool: string,
    private readonly tell: (at: WalletProgress) => void,
  ) {}

  static async open(deps: WalletDeps): Promise<HowlWallet> {
    const { tokens, progress, ...rest } = deps;
    const tell = progress ?? (() => undefined);
    const wallet: HowlWallet = new HowlWallet(
      await HowlClient.open({
        ...rest,
        progress: (at) => {
          if (SENDS.has(at.step)) wallet.#sent++;
          tell(at);
        },
      }),
      tokens,
      deps.config.chainId,
      getAddress(deps.config.pool),
      tell,
    );
    return wallet;
  }

  get account(): string | null {
    return this.client.account;
  }

  get spendsBy(): "wallet" | "relayer" {
    return this.client.spendsBy;
  }

  connect(signer: AccountSigner | null): Promise<void> {
    return this.client.connect(signer);
  }

  async newAddress(): Promise<string> {
    return encodeAddress((await this.client.newAddress()).address);
  }

  async balance(): Promise<WalletBalance> {
    const state = await this.client.sync();
    const notes = plannable(state);
    const cMintX = mintKeyX(state);
    return {
      block: state.block,
      tokens: this.tokens.map((token) => {
        const { total, inOneTx } = spendableBalance(
          notes,
          this.#asset(token),
          cMintX,
        );
        return { ...token, total, inOneTransaction: inOneTx };
      }),
      servedBy: state.servedBy,
      ...(state.servedReason === undefined
        ? {}
        : { servedReason: state.servedReason }),
    };
  }

  shield(token: string, amount: bigint): Promise<Sent> {
    return this.#one("shield", async () => {
      const t = this.#token(token);
      positive(amount);
      const held = await this.client.accountBalance(t.address);
      if (held < amount)
        throw new ClientError(
          "INSUFFICIENT_FUNDS",
          `the public account holds ${shown(held, t)}, less than ${shown(amount, t)}`,
          { held: held.toString(), needed: amount.toString() },
        );
      await this.#requireEntry(t, amount);
      const { txHash } = await this.client.deposit(t.address, amount);
      return { txHash, transactions: this.#sent };
    });
  }

  pay(token: string, amount: bigint, to: string): Promise<Sent> {
    return this.#one("pay", async () => {
      const t = this.#token(token);
      positive(amount);
      const payee = await this.#payee(to);
      const leaf = await this.#noteFor(t, amount, "TRANSFER");
      const { txHash } = await this.client.transfer(
        leaf,
        payee,
        amount,
        NO_MEMO,
      );
      return { txHash, transactions: this.#sent };
    });
  }

  cashOut(token: string, amount: bigint, to: string): Promise<CashedOut> {
    return this.#one("cashOut", async () => {
      const t = this.#token(token);
      positive(amount);
      const recipient = publicAddress(to);
      await this.#requireOutflow(t, amount);
      const leaf = await this.#noteFor(t, amount, "WITHDRAW");
      if (this.#sent > 0) await this.#requireOutflow(t, amount);
      const landed = await this.client.withdraw(leaf, amount, recipient);
      const payout = await this.client.limits.queuedPayout(landed);
      const said = { txHash: landed.txHash, transactions: this.#sent };
      return payout === null
        ? { ...said, status: "paid" }
        : { ...said, status: "queued", until: date(payout.releaseAt), payout };
    });
  }

  async pending(): Promise<PendingAction | null> {
    const last = await this.client.settle();
    if (last === null) return null;
    const call = callOf(last.action);
    switch (last.now) {
      case "open":
        return {
          call,
          txHash: last.action.txHash,
          status: "waiting",
          expiresAt: date(last.action.expiry),
        };
      case "expired":
        return { call, txHash: last.action.txHash, status: "expired" };
      case "landed":
        return {
          call,
          txHash: last.txHash,
          status: "landed",
          payout:
            call === "cashOut"
              ? await this.client.limits.queuedPayout(last)
              : null,
        };
    }
  }

  async sendPending(): Promise<Sent> {
    const { txHash } = await this.client.sendOpenAction();
    return { txHash, transactions: 1 };
  }

  /** One call at a time, and never the same one again right after one whose result the user has not been told: that one
   *  may have landed, and a repeat would pay twice. */
  async #one<T>(call: ActionCall, run: () => Promise<T>): Promise<T> {
    if (this.#running !== null)
      throw new ClientError(
        "ACTION_OPEN",
        `a ${this.#running} is running; wait for it to finish`,
        { running: this.#running },
      );
    this.#running = NOUN[call];
    this.#sent = 0;
    try {
      const open = await this.client.openAction();
      if (open !== null) {
        const last = await this.client.settle();
        if (last?.now === "open") throw stillOpen(NOUN[call], last.action);
        if (last?.now === "landed" && callOf(open) === call)
          throw new ClientError(
            "EARLIER_LANDED",
            `the ${NOUN[call]} sent earlier has landed in transaction ${last.txHash}, so nothing new was sent; check the balance, and ask again if you want another one`,
            { txHash: last.txHash },
          );
      }
      return await run();
    } catch (cause) {
      throw this.#plain(cause);
    } finally {
      this.#running = null;
    }
  }

  /** The planner's and the pool's own refusals in the wallet's words. */
  #plain(cause: unknown): unknown {
    if (cause instanceof PlanError) {
      const short =
        cause.reason === "INSUFFICIENT_TOTAL" ||
        cause.reason === "NO_NOTES_FOR_ASSET";
      return new ClientError(
        short ? "INSUFFICIENT_FUNDS" : "NOTE_SELECTION",
        cause.message,
        { ...cause.detail },
        cause,
      );
    }
    if (!(cause instanceof ClientError) || cause.code !== "SUBMISSION")
      return cause;
    switch (cause.context.errorName) {
      case "EntryAboveDepositCap":
      case "EntryCapExceeded":
      case "DailyOutflowLimitReached":
      case "InstantOutflowSpent":
        return new ClientError(
          "ABOVE_LIMIT",
          "the pool's limit moved while the wallet was proving, and nothing was sent; ask again to see what fits now",
          cause.context,
          cause,
        );
      case "RecipientCannotAcceptWithdraw":
      case "RecipientRejectedWithdraw":
        return new ClientError(
          "BAD_INPUT",
          "that address is a contract that takes no payout from the pool, and nothing was sent; use an ordinary account",
          cause.context,
          cause,
        );
      default:
        return cause;
    }
  }

  /** The leaf of a note that covers `amount`, after as many preparing transactions as that takes. */
  async #noteFor(
    token: WalletToken,
    amount: bigint,
    op: "WITHDRAW" | "TRANSFER",
  ): Promise<bigint> {
    const home = plannableAddress({ d: 0n, holder: { kind: "key" } });
    for (let prepared = 0; ; prepared++) {
      const state = await this.client.sync();
      const step = nextStep(plannable(state), {
        op,
        assetId: this.#asset(token),
        target: amount,
        currentCMintX: mintKeyX(state),
        home,
        lostThroughLeaf: state.lostThroughLeaf,
      });
      if (step.do === "spend") return step.leaf;
      if (prepared === MAX_PREPARING)
        throw new ClientError(
          "NOTE_SELECTION",
          `${shown(amount, token)} is spread over too many small notes: ${prepared} steps merged some of them; ask again to go on, or for a smaller amount`,
          { prepared: prepared.toString() },
        );
      this.tell({ step: "preparing", why: step.why });
      await this.#prepare(step);
    }
  }

  async #prepare(
    step: Exclude<ReturnType<typeof nextStep>, { do: "spend" }>,
  ): Promise<LandedAction> {
    switch (step.do) {
      case "split":
        return this.client.split(step.leaf, step.first);
      case "join":
        return this.client.join(...step.leaves);
      case "move":
        return this.client.transfer(
          step.leaf,
          (await this.client.ownAddress()).address,
          step.value,
          NO_MEMO,
        );
    }
  }

  async #requireEntry(token: WalletToken, amount: bigint): Promise<void> {
    const room = await this.client.limits.entry(token.address);
    if (!room.open)
      throw new ClientError(
        "ABOVE_LIMIT",
        `the pool takes no ${token.symbol} now`,
        { limit: "closed" },
      );
    if (room.perDeposit !== null && amount > room.perDeposit)
      throw new ClientError(
        "ABOVE_LIMIT",
        `one deposit carries at most ${shown(room.perDeposit, token)}`,
        { limit: "deposit", max: room.perDeposit.toString() },
      );
    if (room.inPool !== null && amount > room.inPool)
      throw new ClientError(
        "ABOVE_LIMIT",
        `the pool has room for ${shown(room.inPool, token)} more`,
        { limit: "pool", max: room.inPool.toString() },
      );
  }

  async #requireOutflow(token: WalletToken, amount: bigint): Promise<void> {
    const { total, nextWindowAt } = await this.client.limits.outflow(
      token.address,
    );
    if (amount > total)
      throw new ClientError(
        "ABOVE_LIMIT",
        `the pool pays out at most ${shown(total, token)} more until ${date(nextWindowAt).toISOString()}`,
        {
          limit: "daily",
          max: total.toString(),
          nextWindowAt: nextWindowAt.toString(),
        },
      );
  }

  #token(named: string): WalletToken {
    const token = this.tokens.find(
      (t) =>
        t.symbol === named || t.address.toLowerCase() === named.toLowerCase(),
    );
    if (token === undefined)
      throw new ClientError(
        "BAD_INPUT",
        `this wallet knows no token ${named}; it knows ${this.tokens.map((t) => t.symbol).join(", ")}`,
        { token: named },
      );
    return token;
  }

  #asset(token: WalletToken): string {
    return assetId(BigInt(token.address), this.chainId).toString();
  }

  async #payee(to: string): Promise<PaymentAddress> {
    let payee: PaymentAddress;
    try {
      payee = await decodeAddress(to.trim());
    } catch (cause) {
      if (!(cause instanceof AddressDecodeError)) throw cause;
      throw new ClientError("BAD_INPUT", cause.message, {}, cause);
    }
    if (payee.chainId !== this.chainId || payee.pool !== this.pool)
      throw new ClientError(
        "BAD_INPUT",
        "that address belongs to another pool; ask the payee for one made on this pool",
        { chainId: payee.chainId.toString(), pool: payee.pool },
      );
    return payee;
  }
}

function positive(amount: bigint): void {
  if (amount <= 0n || amount >= UINT128)
    throw new ClientError("BAD_INPUT", "the amount must be above 0", {
      amount: amount.toString(),
    });
}

function publicAddress(to: string): string {
  const text = to.trim();
  if (!isAddress(text) || getAddress(text) === ZeroAddress)
    throw new ClientError("BAD_INPUT", `${text} is no public address`, {
      address: text,
    });
  return getAddress(text);
}

const shown = (amount: bigint, token: WalletToken): string =>
  `${formatUnits(amount, token.decimals)} ${token.symbol}`;

const mintKeyX = (state: ClientState): bigint =>
  ComplianceKeyRing.from(state.history.complianceKeys).current().key.x;

const plannable = (state: ClientState): PlannableNote[] =>
  HowlClient.unspent(state)
    .filter((n) => HowlClient.spendableNow(state, n))
    .map((n) => ({
      leafIndex: Number(n.leafIndex),
      assetId: n.note.assetId.toString(),
      value: n.note.value,
      cMintX: n.note.cMintX,
      address: plannableAddress(n),
    }));
