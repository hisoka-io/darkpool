import { formatUnits, getAddress, isAddress, ZeroAddress } from "ethers";
import {
  AddressDecodeError,
  decodeAddress,
  encodeAddress,
  type IssuedAddress,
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
  type FeeOffer,
  HowlClient,
  type LandedAction,
  stillOpen,
} from "./client.js";
import { ClientError } from "./errors.js";
import { feeStep, type FeeStep } from "./feeStep.js";
import { nextStep } from "./nextStep.js";
import type { OutflowRoom } from "./limits.js";
import type { Landing, OpenAction, QueuedPayout } from "./rows.js";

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
    /** It landed, and whether it was paid at once could not be read: the transaction shows it. */
    | { readonly status: "landed" }
    | {
        readonly status: "queued";
        /** From then on anyone may release it to its recipient: `release(id)` on `queue`. */
        readonly until: Date;
        readonly payout: QueuedPayout;
      }
  );

/** A payment or a cash out an exit landed for a fee from another note. */
export interface PaidFee {
  /** What that note paid, in the fee token's smallest unit; 0 when somebody else paid the exit. */
  readonly fee: bigint;
}

/** What an exit asks now to land a payment or a cash out. */
export interface FeeEstimate {
  readonly token: WalletToken;
  readonly fee: bigint;
  /** A limit to agree to, with room for the price to move while the wallet proves. */
  readonly max: bigint;
}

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
  /** `payout`: null when a cash out was paid at once, and for every other call. */
  | {
      readonly status: "landed";
      readonly payout: Landing["payout"];
      /** What a note of the wallet paid the exit that landed it; absent when no fee was offered. */
      readonly fee?: bigint;
    }
  | { readonly status: "expired" }
);

export type WalletProgress =
  | ClientProgress
  | {
      /** A transaction the wallet needs before the one asked for. `restored`: the wallet was opened from its phrase
       *  and splits a note once before it pays from it. `merging`: two notes become one. `gathering`: a note moves to
       *  the wallet's own address so it can be merged. `fee`: the wallet holds one note for the amount and the fee, and
       *  splits it, since the fee comes from another note than the payment. */
      readonly step: "preparing";
      readonly why: "restored" | "merging" | "gathering" | "fee";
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
  /** The token an exit takes for landing `payWithFee` and `cashOutWithFee`, or null when the wallet knows no exits. */
  readonly feeToken: WalletToken | null;
  /** Asks an exit what it takes for a payment or a cash out now: what to show before the user agrees to a fee. */
  estimateFee(call: "pay" | "cashOut"): Promise<FeeEstimate>;
  /** `pay`, landed by an exit that another note of the wallet pays, at most `maxFee`: neither the public account nor a
   *  relayer sends it. The exact fee arrives as the progress step `fee` before anything is sent. */
  payWithFee(
    token: string,
    amount: bigint,
    to: string,
    maxFee: bigint,
  ): Promise<Sent & PaidFee>;
  /** `cashOut`, landed the same way. */
  cashOutWithFee(
    token: string,
    amount: bigint,
    to: string,
    maxFee: bigint,
  ): Promise<CashedOut & PaidFee>;
  /** What became of the last action, when the wallet did not see its result: null when nothing is open. */
  pending(): Promise<PendingAction | null>;
  /** Sends the waiting action again, word for word, from the public account: the way out when a relayer is away. One an
   *  exit was to land goes to the exits again, is paid once at most, and the answer then names its fee. */
  sendPending(): Promise<Sent & Partial<PaidFee>>;
}

/** How often a payment picks its note again after the pool said one was spent. */
const PICKS = 3;

/** The most steps the wallet takes to prepare one payment. */
const MAX_PREPARING = 30;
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

const homeKey = ({ d }: IssuedAddress): string =>
  plannableAddress({ d, holder: { kind: "key" } });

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
    readonly chainId: bigint,
    private readonly pool: string,
    private readonly tell: (at: WalletProgress) => void,
    readonly feeToken: WalletToken | null,
  ) {}

  static async open(deps: WalletDeps): Promise<HowlWallet> {
    const { tokens, progress, ...rest } = deps;
    const tell = progress ?? (() => undefined);
    const feeToken =
      deps.paid === undefined ? null : getAddress(deps.paid.feeToken);
    const shownFeeToken =
      tokens.find((t) => getAddress(t.address) === feeToken) ?? null;
    if (feeToken !== null && shownFeeToken === null)
      throw new ClientError(
        "CONFIG",
        `the exits take their fee in ${feeToken}, which is not among this wallet's tokens`,
        { feeToken },
      );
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
      shownFeeToken,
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
    const state = await this.client.sync(undefined, true);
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
      await this.#fits(t, amount, "in");
      const { txHash } = await this.client.deposit(t.address, amount);
      return { txHash, transactions: this.#sent };
    });
  }

  pay(token: string, amount: bigint, to: string): Promise<Sent> {
    return this.#one("pay", async () => {
      const t = this.#token(token);
      positive(amount);
      const payee = await this.#payee(to);
      await this.#fits(t, amount, "neither");
      const { txHash } = await this.#fromNote(t, amount, "TRANSFER", (leaf) =>
        this.client.transfer(leaf, payee, amount, NO_MEMO),
      );
      return { txHash, transactions: this.#sent };
    });
  }

  cashOut(token: string, amount: bigint, to: string): Promise<CashedOut> {
    return this.#one("cashOut", async () => {
      const t = this.#token(token);
      positive(amount);
      const recipient = publicAddress(to);
      let room = await this.#fits(t, amount, "out");
      const { txHash, payout } = await this.#fromNote(
        t,
        amount,
        "WITHDRAW",
        async (leaf) => {
          if (this.#sent > 0) room = await this.#fits(t, amount, "out");
          return this.client.withdraw(leaf, amount, recipient);
        },
      );
      return {
        txHash,
        transactions: this.#sent,
        ...paidOut(amount, room, payout),
      };
    });
  }

  async estimateFee(call: "pay" | "cashOut"): Promise<FeeEstimate> {
    const token = this.#feeToken();
    return {
      token,
      ...(await this.client.quoteFee(call === "pay" ? "transfer" : "withdraw")),
    };
  }

  payWithFee(
    token: string,
    amount: bigint,
    to: string,
    maxFee: bigint,
  ): Promise<Sent & PaidFee> {
    return this.#one("pay", async () => {
      const t = this.#token(token);
      positive(amount);
      positive(maxFee);
      const payee = await this.#payee(to);
      await this.#feeFits(t, 0n, maxFee);
      const { txHash, fee = 0n } = await this.#fromNotes(
        t,
        amount,
        "TRANSFER",
        maxFee,
        (leaf, offer) =>
          this.client.transfer(leaf, payee, amount, NO_MEMO, false, offer),
      );
      return { txHash, transactions: this.#sent, fee };
    });
  }

  cashOutWithFee(
    token: string,
    amount: bigint,
    to: string,
    maxFee: bigint,
  ): Promise<CashedOut & PaidFee> {
    return this.#one("cashOut", async () => {
      const t = this.#token(token);
      positive(amount);
      positive(maxFee);
      const recipient = publicAddress(to);
      let room = await this.#feeFits(t, amount, maxFee);
      const {
        txHash,
        payout,
        fee = 0n,
      } = await this.#fromNotes(
        t,
        amount,
        "WITHDRAW",
        maxFee,
        async (leaf, offer) => {
          if (this.#sent > 0) room = await this.#feeFits(t, amount, maxFee);
          return this.client.withdraw(leaf, amount, recipient, offer);
        },
      );
      return {
        txHash,
        transactions: this.#sent,
        fee,
        ...paidOut(amount, room, payout),
      };
    });
  }

  async pending(): Promise<PendingAction | null> {
    const last = await this.client.settle(true);
    if (last === null) return null;
    const call = callOf(last.action);
    if (last.now !== "open")
      await this.client.told([
        {
          action: last.action,
          landing: last.now === "landed" ? last.landing : null,
        },
      ]);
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
          txHash: last.landing.txHash,
          status: "landed",
          payout: last.landing.payout,
          ...(last.landing.fee === undefined ? {} : { fee: last.landing.fee }),
        };
    }
  }

  sendPending(): Promise<Sent & Partial<PaidFee>> {
    return this.#alone("transaction", async (last) => {
      if (last?.now === "landed")
        throw await this.#alreadyLanded(last.action, last.landing);
      const { txHash, fee } = await this.client.sendOpenAction();
      return { txHash, transactions: 1, ...(fee === undefined ? {} : { fee }) };
    });
  }

  /** A call that sends, and never the same one again right after one whose result the user has not been told: that one
   *  may have landed, and a repeat would pay twice. */
  #one<T>(call: ActionCall, run: () => Promise<T>): Promise<T> {
    return this.#alone(NOUN[call], async (last) => {
      if (last?.now === "open") throw stillOpen(NOUN[call], last.action);
      const same = (await this.client.news()).filter(
        (n) => callOf(n.action) === call,
      );
      for (const { action, landing } of same)
        if (landing !== null) throw await this.#alreadyLanded(action, landing);
      // An earlier one that expired is no news to a user who asks again.
      await this.client.told(same);
      return run();
    });
  }

  /** The client's refusal of a repeat, with what it knows of the one that landed. */
  async #repeated(cause: unknown): Promise<ClientError | null> {
    if (!(cause instanceof ClientError) || cause.code !== "EARLIER_LANDED")
      return null;
    const { txHash } = cause.context;
    const news = (await this.client.news()).find(
      (n) => n.landing !== null && n.landing.txHash === (txHash ?? null),
    );
    return news?.landing
      ? this.#alreadyLanded(news.action, news.landing)
      : null;
  }

  async #alreadyLanded(
    action: OpenAction,
    landing: Landing,
  ): Promise<ClientError> {
    await this.client.told([{ action, landing }]);
    const { txHash, payout } = landing;
    const call = callOf(action);
    const queued = payout !== null && payout !== "unknown" ? payout : null;
    return new ClientError(
      "EARLIER_LANDED",
      `the ${NOUN[call]} sent earlier has landed${txHash === null ? "" : ` in transaction ${txHash}`}${queued === null ? "" : `, and its payout waits in the queue until ${date(queued.releaseAt).toISOString()}`}. ${call === "prepare" ? "It only moved notes inside the wallet and paid nobody; ask again to go on" : "Nothing new was sent; check the balance, and ask again if you want another one"}`,
      {
        call,
        ...(txHash === null ? {} : { txHash }),
        ...(queued === null
          ? {}
          : {
              queue: queued.queue,
              payoutId: queued.id.toString(),
              releaseAt: queued.releaseAt.toString(),
            }),
      },
    );
  }

  /** One call at a time, all of it from the account connected when it was asked for. */
  async #alone<T>(
    what: string,
    run: (last: Awaited<ReturnType<HowlClient["settle"]>>) => Promise<T>,
  ): Promise<T> {
    if (this.#running !== null)
      throw new ClientError(
        "ACTION_OPEN",
        `a ${this.#running} is running; wait for it to finish`,
        { running: this.#running },
      );
    this.#running = what;
    this.#sent = 0;
    const release = this.client.holdAccount();
    try {
      return await run(await this.client.settle());
    } catch (cause) {
      const landed = await this.#repeated(cause);
      if (landed !== null) throw landed;
      throw this.#plain(cause);
    } finally {
      release();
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

  /** `spend` of a note that covers `amount`, picked again when the pool says the first pick was spent already. */
  #fromNote<T>(
    token: WalletToken,
    amount: bigint,
    op: "WITHDRAW" | "TRANSFER",
    spend: (leaf: bigint) => Promise<T>,
  ): Promise<T> {
    return this.#picking(async () =>
      spend(await this.#noteFor(token, amount, op)),
    );
  }

  /** `spend` of a note that covers `amount` and another one that covers the fee, picked again the same way. */
  #fromNotes<T>(
    token: WalletToken,
    amount: bigint,
    op: "WITHDRAW" | "TRANSFER",
    maxFee: bigint,
    spend: (leaf: bigint, fee: FeeOffer) => Promise<T>,
  ): Promise<T> {
    return this.#picking(async () => {
      const { leaf, fee } = await this.#notesFor(token, amount, op, maxFee);
      return spend(leaf, { leaf: fee, max: maxFee });
    });
  }

  async #picking<T>(spend: () => Promise<T>): Promise<T> {
    for (let pick = 1; ; pick++) {
      try {
        return await spend();
      } catch (cause) {
        if (
          !(cause instanceof ClientError) ||
          cause.code !== "NOTE_SPENT" ||
          pick >= PICKS
        )
          throw cause;
      }
    }
  }

  /** The leaf of a note that covers `amount`, after as many preparing transactions as that takes. */
  async #noteFor(
    token: WalletToken,
    amount: bigint,
    op: "WITHDRAW" | "TRANSFER",
  ): Promise<bigint> {
    let home: IssuedAddress | null = null;
    for (let prepared = 0; ; prepared++) {
      const state = await this.client.sync();
      const own = await this.client.ownAddress();
      // Every payment shows its address's tag, so an address gathers once: a second time would tie the two together.
      home ??= state.restored.notes.some(
        (n) => n.d === own.d && n.origin === "received",
      )
        ? null
        : own;
      const step = nextStep(plannable(state), {
        op,
        assetId: this.#asset(token),
        target: amount,
        currentCMintX: mintKeyX(state),
        home: home === null ? null : homeKey(home),
        lostThroughLeaf: state.lostThroughLeaf,
        prefer: await this.#mayStillLand(op),
      });
      if (step.do === "spend") return step.leaf;
      if (prepared === MAX_PREPARING)
        throw new ClientError(
          "NOTE_SELECTION",
          `${shown(amount, token)} is spread over too many small notes: ${prepared} steps merged some of them; ask again to go on, or for a smaller amount`,
          { prepared: prepared.toString() },
        );
      this.tell({ step: "preparing", why: step.why });
      if (step.do === "move") home ??= await this.client.gatherAddress(state);
      await this.#prepare(step, home ?? own);
    }
  }

  /** The leaves of a note that covers `amount` and of another that covers `maxFee`, after as many preparing
   *  transactions as that takes. */
  async #notesFor(
    token: WalletToken,
    amount: bigint,
    op: "WITHDRAW" | "TRANSFER",
    maxFee: bigint,
  ): Promise<{ readonly leaf: bigint; readonly fee: bigint }> {
    const feeToken = this.#feeToken();
    let home: IssuedAddress | null = null;
    for (let prepared = 0; ; prepared++) {
      const state = await this.client.sync();
      const own = await this.client.ownAddress();
      home ??= state.restored.notes.some(
        (n) => n.d === own.d && n.origin === "received",
      )
        ? null
        : own;
      const step = feeStep(plannable(state), {
        op,
        assetId: this.#asset(token),
        target: amount,
        currentCMintX: mintKeyX(state),
        home: home === null ? null : homeKey(home),
        lostThroughLeaf: state.lostThroughLeaf,
        prefer: await this.#mayStillLand(op),
        feeAssetId: this.#asset(feeToken),
        maxFee,
      });
      if (step.do === "spend") return step;
      if (step.do === "nothing")
        throw noFeeNote(step.why, amount, token, maxFee, feeToken);
      this.#assertUnseen(step, maxFee, feeToken);
      if (prepared === MAX_PREPARING)
        throw new ClientError(
          "NOTE_SELECTION",
          `${shown(amount, token)} is spread over too many small notes: ${prepared} steps merged some of them; ask again to go on, or for a smaller amount`,
          { prepared: prepared.toString() },
        );
      this.tell({ step: "preparing", why: step.why });
      if (step.do === "move") home ??= await this.client.gatherAddress(state);
      await this.#prepare(step, home ?? own);
    }
  }

  /** Lets a relayer send a step that prepares a paid action, and never the public account: sending it from there would
   *  show that account beside the notes the exits are paid to keep it away from. */
  #assertUnseen(
    step: Exclude<FeeStep, { do: "spend" } | { do: "nothing" }>,
    maxFee: bigint,
    feeToken: WalletToken,
  ): void {
    if (this.spendsBy === "relayer") return;
    if (step.why === "fee")
      throw new ClientError(
        "NO_FEE_NOTE",
        `one note holds both the amount and the fee, and the fee has to come from another one. Without a relayer only the public account could split it, which would show that account beside the note, so nothing was sent; shield or receive a second note that covers ${shown(maxFee, feeToken)}, or send without a fee`,
        { why: "one-note", maxFee: maxFee.toString() },
      );
    throw new ClientError(
      "NOTE_SELECTION",
      "no single note covers the amount yet. Without a relayer only the public account could merge some, which would show that account beside them, so nothing was sent; ask for a smaller amount, or send without a fee",
      { why: step.why },
    );
  }

  /** The notes a relayer's refused calls of this kind spend: such a call may land after all, and one that spends the
   *  same note shuts it out. */
  async #mayStillLand(op: "WITHDRAW" | "TRANSFER"): Promise<readonly bigint[]> {
    const action = op === "WITHDRAW" ? "withdraw" : "transfer";
    return (await this.client.actions()).flatMap((a) =>
      a.state === "refused" && a.action === action && !a.internal
        ? a.spends
        : [],
    );
  }

  async #prepare(
    step: Exclude<FeeStep, { do: "spend" } | { do: "nothing" }>,
    home: IssuedAddress,
  ): Promise<LandedAction> {
    switch (step.do) {
      case "split":
        return this.client.split(step.leaf, step.first);
      case "join":
        return this.client.join(...step.leaves);
      case "move":
        return this.client.transfer(
          step.leaf,
          home.address,
          step.value,
          NO_MEMO,
          true,
        );
    }
  }

  /** Holds `amount` to the pool's limits for the way it goes. All limits are read whichever way that is. */
  async #fits(
    token: WalletToken,
    amount: bigint,
    way: "in" | "out" | "neither",
  ): Promise<OutflowRoom> {
    const rooms = await this.client.limits.rooms(
      this.tokens.map((t) => t.address),
    );
    const room = rooms.get(token.address);
    if (room === undefined)
      throw new ClientError("CONFIG", `no limits read for ${token.symbol}`);
    const { entry, out } = room;
    if (way === "neither") return out;
    const above = (message: string, limit: string, max?: bigint) =>
      new ClientError("ABOVE_LIMIT", message, {
        limit,
        ...(max === undefined ? {} : { max: max.toString() }),
        ...(way === "in" ? {} : { nextWindowAt: out.nextWindowAt.toString() }),
      });
    if (way === "out") {
      if (amount > out.total)
        throw above(
          `the pool pays out at most ${shown(out.total, token)} more until ${date(out.nextWindowAt).toISOString()}`,
          "daily",
          out.total,
        );
      return out;
    }
    if (!entry.open)
      throw above(`the pool takes no ${token.symbol} now`, "closed");
    if (entry.perDeposit !== null && amount > entry.perDeposit)
      throw above(
        `one deposit carries at most ${shown(entry.perDeposit, token)}`,
        "deposit",
        entry.perDeposit,
      );
    if (entry.inPool !== null && amount > entry.inPool)
      throw above(
        `the pool has room for ${shown(entry.inPool, token)} more`,
        "pool",
        entry.inPool,
      );
    return out;
  }

  /** Holds `amount` and a fee to what can still leave the pool; the fee waits in no queue, so it has to fit into what is
   *  paid at once. */
  async #feeFits(
    token: WalletToken,
    amount: bigint,
    maxFee: bigint,
  ): Promise<OutflowRoom> {
    const feeToken = this.#feeToken();
    const room = await this.#fits(token, amount, "out");
    const { instant, nextWindowAt } = await this.#fits(feeToken, maxFee, "out");
    const before =
      token.address === feeToken.address && amount <= instant ? amount : 0n;
    if (before + maxFee > instant)
      throw new ClientError(
        "ABOVE_LIMIT",
        `the pool pays out ${shown(instant, feeToken)} at once until ${date(nextWindowAt).toISOString()}, too little for ${before === 0n ? "" : "the amount and "}a fee of up to ${shown(maxFee, feeToken)}`,
        {
          limit: "instant",
          max: instant.toString(),
          nextWindowAt: nextWindowAt.toString(),
        },
      );
    return room;
  }

  #feeToken(): WalletToken {
    if (this.feeToken === null)
      throw new ClientError(
        "CONFIG",
        "this wallet was opened without exits that take a fee, and nothing was sent",
      );
    return this.feeToken;
  }

  #token(named: string): WalletToken {
    const token = this.tokens.find(
      (t) =>
        t.symbol === named || t.address.toLowerCase() === named.toLowerCase(),
    );
    if (token === undefined)
      throw new ClientError(
        "BAD_INPUT",
        `this wallet knows no such token; it knows ${this.tokens.map((t) => t.symbol).join(", ")}`,
      );
    return token;
  }

  #asset(token: WalletToken): string {
    return assetId(BigInt(token.address), this.chainId).toString();
  }

  async #payee(to: string): Promise<PaymentAddress> {
    if (isAddress(to.trim()))
      throw new ClientError(
        "BAD_INPUT",
        "that is a public address; `pay` takes a payment address that starts with hiso1, and `cashOut` pays a public one",
      );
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
    // Not repeated here: people paste phrases into address fields, and errors end up in logs.
    throw new ClientError(
      "BAD_INPUT",
      "that is no public address (0x and 40 digits)",
    );
  return getAddress(text);
}

/** What became of a landed cash out of `amount`, asked for while the pool had `room`. */
function paidOut(
  amount: bigint,
  room: OutflowRoom,
  payout: Landing["payout"],
):
  | { readonly status: "paid" | "landed" }
  | {
      readonly status: "queued";
      readonly until: Date;
      readonly payout: QueuedPayout;
    } {
  // A node that left the queue's rows out would make a booked payout look paid.
  if (payout === null)
    return { status: amount > room.instant ? "landed" : "paid" };
  return payout === "unknown"
    ? { status: "landed" }
    : { status: "queued", until: date(payout.releaseAt), payout };
}

function noFeeNote(
  why: "one-note" | "no-fee-note" | "too-little",
  amount: bigint,
  token: WalletToken,
  maxFee: bigint,
  feeToken: WalletToken,
): ClientError {
  const fee = `a fee of up to ${shown(maxFee, feeToken)}`;
  if (why === "too-little")
    return new ClientError(
      "INSUFFICIENT_FUNDS",
      `the wallet holds enough for ${shown(amount, token)} and not for ${fee} on top; nothing was sent`,
      { needed: (amount + maxFee).toString(), maxFee: maxFee.toString() },
    );
  return new ClientError(
    "NO_FEE_NOTE",
    `the fee has to come from another note than the payment, and ${why === "one-note" ? "this wallet holds one note" : "no other note covers it"}; nothing was sent. Shield or receive a second note that covers ${fee}, or send without a fee`,
    { why, maxFee: maxFee.toString() },
  );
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
