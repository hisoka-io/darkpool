/**
 * A stand-in for the wallet with the same calls, for building a page's screens offline: balances live in memory, no
 * chain, no proofs, no keys. `fail` makes the next call end in an error of your choice, and `leaveOpen` makes its
 * result stay unknown, so every screen can be reached.
 */
import { getAddress, isAddress, parseUnits } from "ethers";
import type { AccountSigner } from "../client/client.js";
import { ClientError, type ClientErrorCode } from "../client/errors.js";
import {
  RUNTIME_ERROR_CODES,
  type RuntimeErrorCode,
  WalletRuntimeError,
} from "../errors.js";
import { HOWL_SEPOLIA } from "../client/networks.js";
import type { PageWallet } from "../client/pageWallet.js";
import type {
  ActionCall,
  CashedOut,
  FeeEstimate,
  PaidFee,
  PendingAction,
  Sent,
  WalletBalance,
  WalletProgress,
  WalletToken,
} from "../client/wallet.js";

export interface FakeWalletOptions {
  /** What the wallet holds at the start, by token symbol, in smallest units. */
  readonly holds?: Readonly<Record<string, bigint>>;
  readonly tokens?: readonly WalletToken[];
  /** How long each step of a call takes. */
  readonly stepMs?: number;
  readonly spendsBy?: "wallet" | "relayer";
  /** The public account shown as connected; null for a visitor who has not connected one. */
  readonly account?: string | null;
  /** The most a cash out pays at once, in whole tokens; above it a day's wait. */
  readonly instant?: number;
  /** The token exits take their fee in, by symbol; the first one unless set, and null for a wallet without exits. */
  readonly feeToken?: string | null;
  /** What an exit asks, in the fee token's smallest unit. */
  readonly fee?: bigint;
  readonly progress?: (at: WalletProgress) => void;
  /** What the public account holds, by token symbol, in smallest units; without limit unless set. */
  readonly accountHolds?: Readonly<Record<string, bigint>>;
}

const ACCOUNT = "0x000000000000000000000000000000000000dEaD";
const QUEUE_SECONDS = 86_400;
const LIFETIME_MS = 1_800_000;
const FEE = 40_000n;
/** The pool's caps on Sepolia, in whole tokens. */
const DEPOSIT_CAPS: Readonly<Record<string, string>> = {
  hUSD: "1000",
  hETH: "0.3",
};
/** What can still go wrong when nothing is sent: the next `balance`, `newAddress` or `pending` ends in it. */
const READING: ReadonlySet<string> = new Set([
  "CHAIN_STATE",
  "NODE_INCOMPLETE",
  "ADDRESS_LIMIT",
  "CONFIG",
  "STORE_FAILED",
  "STORE_UNREADABLE",
]);
const SENTENCES: Partial<Record<ClientErrorCode, string>> = {
  NO_ACCOUNT:
    "this needs a public account to send from; connect one and try again. Nothing was sent",
  WRONG_NETWORK:
    "your account is on chain 1, and this pool is on chain 11155111; switch the account's network and try again. Nothing was sent",
  DECLINED:
    "deposit: your account did not send it (declined), and nothing was sent",
  NO_GAS:
    "deposit: your account has too little ETH for the network fee, and nothing was sent",
  INSUFFICIENT_FUNDS: "holding 1.0 hUSD, need 2.0 hUSD",
  ABOVE_LIMIT: "the pool pays out at most 6250.0 hUSD more today",
  FEE_TOO_HIGH:
    "transfer: the exit asks more than the 40000 agreed to, and nothing was sent; ask for its fee again",
  NO_FEE_NOTE:
    "the fee has to come from another note than the payment, and this wallet holds one note; nothing was sent. Shield or receive a second note that covers it, or send without a fee",
  PROVER:
    "the proof was not made, and nothing was sent (out of memory); try again",
  CHAIN_STATE:
    "the latest block: no node answers (Failed to fetch; Failed to fetch); check the connection and try again",
  NODE_INCOMPLETE:
    "the pool's rows are missing or changed; read again, or read from another node",
};
const CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";

const UNPAID_ADDRESSES = 20;

type Context = Readonly<Record<string, string>>;
/** What the wallet's errors carry, so a screen built on the stand-in shows what the real one will. */
const CONTEXTS: Partial<Record<ClientErrorCode, Context>> = {
  ABOVE_LIMIT: {
    limit: "daily",
    max: "6250000000",
    nextWindowAt: String(
      (Math.floor(Date.now() / 1000 / QUEUE_SECONDS) + 1) * QUEUE_SECONDS,
    ),
  },
  INSUFFICIENT_FUNDS: { held: "1000000", needed: "2000000" },
  EARLIER_LANDED: { txHash: `0x${"ab".repeat(32)}` },
  WRONG_NETWORK: { accountChainId: "1", poolChainId: "11155111" },
};

const random = (length: number, of: string): string =>
  Array.from(
    crypto.getRandomValues(new Uint8Array(length)),
    (b) => of[b % of.length],
  ).join("");
const hash = (): string => `0x${random(64, "0123456789abcdef")}`;

interface Waiting {
  readonly call: ActionCall;
  readonly txHash: string;
  readonly expiresAt: Date;
  readonly symbol: string;
  /** What it does to the balance once it lands. */
  readonly by: bigint;
  /** What the exit takes then; undefined when none was offered a fee. */
  readonly fee?: bigint;
  readonly status: "waiting" | "landed" | "expired";
}

const ACTIONS = {
  shield: "deposit",
  pay: "transfer",
  cashOut: "withdraw",
} as const;

const isRuntime = (
  code: ClientErrorCode | RuntimeErrorCode,
): code is RuntimeErrorCode =>
  (RUNTIME_ERROR_CODES as readonly string[]).includes(code);

const told = (
  code: ClientErrorCode | RuntimeErrorCode,
  context: Context = CONTEXTS[code as ClientErrorCode] ?? {},
): ClientError | WalletRuntimeError =>
  isRuntime(code)
    ? new WalletRuntimeError(
        code,
        "this browser's storage is full, damaged or held by another tab",
        context,
      )
    : new ClientError(
        code,
        SENTENCES[code] ?? "something went wrong; nothing was lost",
        context,
      );

const earlier = (txHash: string): ClientError =>
  new ClientError(
    "EARLIER_LANDED",
    `the one sent earlier has landed in transaction ${txHash}. Nothing new was sent; check the balance, and ask again if you want another one`,
    { txHash },
  );

export class FakeWallet implements PageWallet {
  readonly tokens: readonly WalletToken[];
  readonly spendsBy: "wallet" | "relayer";
  readonly feeToken: WalletToken | null;
  #account: string | null;
  readonly #holds = new Map<string, bigint>();
  readonly #options: FakeWalletOptions;
  #block = 1;
  #running = false;
  #next:
    | {
        readonly code: ClientErrorCode | RuntimeErrorCode;
        readonly context: Context;
      }
    | "open"
    | null = null;
  #preparing: "restored" | "merging" | "gathering" | "fee" | null = null;
  /** Addresses given out since one was last paid. */
  #given = 0;
  #waiting: Waiting | null = null;

  constructor(options: FakeWalletOptions = {}) {
    this.#options = options;
    this.tokens = options.tokens ?? HOWL_SEPOLIA.tokens;
    this.spendsBy = options.spendsBy ?? "wallet";
    this.feeToken =
      options.feeToken === null
        ? null
        : options.feeToken === undefined
          ? (this.tokens[0] ?? null)
          : this.#token(options.feeToken);
    this.#account = options.account === undefined ? ACCOUNT : options.account;
    for (const t of this.tokens)
      this.#holds.set(t.symbol, options.holds?.[t.symbol] ?? 0n);
  }

  get account(): string | null {
    return this.#account;
  }

  /** The next call that sends rejects with `code`, and with the context the wallet gives it unless you name another. A
   *  code that also meets a reading call ends the next call of any kind. */
  fail(
    code: ClientErrorCode | RuntimeErrorCode,
    context: Context = CONTEXTS[code as ClientErrorCode] ?? {},
  ): void {
    if (code === "UNCONFIRMED") this.leaveOpen();
    else this.#next = { code, context };
  }

  /** The next payment or cash out needs steps before it, and says so. */
  prepare(why: "restored" | "merging" | "gathering" | "fee"): void {
    this.#preparing = why;
  }

  /** The next call that sends ends without a result, so `pending` has something to say. */
  leaveOpen(): void {
    this.#next = "open";
  }

  /** Decides what becomes of the open action; the next `pending` says so. */
  settle(landed: boolean): void {
    if (this.#waiting !== null)
      this.#waiting = {
        ...this.#waiting,
        status: landed ? "landed" : "expired",
      };
  }

  async connect(signer: AccountSigner | null): Promise<void> {
    this.#account = signer === null ? null : await signer.getAddress();
  }

  async newAddress(): Promise<string> {
    await this.#pause();
    this.#failReading();
    if (this.#given === UNPAID_ADDRESSES)
      throw new ClientError(
        "ADDRESS_LIMIT",
        `${UNPAID_ADDRESSES} addresses in a row wait for a payment; use one already given out until one is paid`,
      );
    this.#given++;
    return `hiso1${random(274, CHARSET)}`;
  }

  /** Someone pays `amount` to an address this wallet gave out. */
  receive(token: string, amount: bigint): void {
    this.#given = 0;
    this.#add(this.#token(token).symbol, amount);
  }

  close(): Promise<void> {
    return Promise.resolve();
  }

  async balance(): Promise<WalletBalance> {
    await this.#pause();
    this.#failReading();
    return {
      block: ++this.#block,
      servedBy: "logs",
      tokens: this.tokens.map((t) => {
        const total = this.#holds.get(t.symbol) ?? 0n;
        const inOneTransaction =
          this.#preparing === "merging" ? total / 2n : total;
        return { ...t, total, inOneTransaction };
      }),
    };
  }

  shield(token: string, amount: bigint): Promise<Sent> {
    return this.#send("shield", token, amount, (t) => {
      const cap = DEPOSIT_CAPS[t.symbol];
      if (cap !== undefined && amount > parseUnits(cap, t.decimals))
        throw new ClientError(
          "ABOVE_LIMIT",
          `one deposit carries at most ${cap} ${t.symbol}`,
          { limit: "deposit", max: parseUnits(cap, t.decimals).toString() },
        );
      const has = this.#options.accountHolds?.[t.symbol];
      if (has !== undefined && amount > has)
        throw new ClientError(
          "INSUFFICIENT_FUNDS",
          `the public account holds less ${t.symbol} than that`,
          { held: has.toString(), needed: amount.toString() },
        );
      return amount;
    });
  }

  pay(token: string, amount: bigint, to: string): Promise<Sent> {
    return this.#pay(token, amount, to);
  }

  #pay(token: string, amount: bigint, to: string, fee?: bigint): Promise<Sent> {
    return this.#send(
      "pay",
      token,
      amount,
      () => {
        if (!/^hiso1[a-z0-9]{100,}$/.test(to.trim()))
          throw new ClientError("BAD_INPUT", "that is no payment address");
        return -amount;
      },
      fee,
    );
  }

  async #cashOut(token: string, amount: bigint, to: string, fee?: bigint) {
    let recipient = "";
    const sent = await this.#send(
      "cashOut",
      token,
      amount,
      () => {
        if (!isAddress(to.trim()))
          throw new ClientError("BAD_INPUT", "that is no public address");
        recipient = getAddress(to.trim());
        return -amount;
      },
      fee,
    );
    return { sent, recipient };
  }

  async cashOut(token: string, amount: bigint, to: string): Promise<CashedOut> {
    const { sent, recipient } = await this.#cashOut(token, amount, to);
    return { ...sent, ...this.#paidOut(token, amount, recipient) };
  }

  async estimateFee(): Promise<FeeEstimate> {
    await this.#pause();
    this.#failReading();
    const fee = this.#options.fee ?? FEE;
    return { token: this.#exitsToken(), fee, max: fee + fee / 4n + 1n };
  }

  async payWithFee(
    token: string,
    amount: bigint,
    to: string,
    maxFee: bigint,
  ): Promise<Sent & PaidFee> {
    const fee = this.#agreed(maxFee);
    return { ...(await this.#pay(token, amount, to, fee)), fee };
  }

  async cashOutWithFee(
    token: string,
    amount: bigint,
    to: string,
    maxFee: bigint,
  ): Promise<CashedOut & PaidFee> {
    const fee = this.#agreed(maxFee);
    const { sent, recipient } = await this.#cashOut(token, amount, to, fee);
    return { ...sent, fee, ...this.#paidOut(token, amount, recipient) };
  }

  #exitsToken(): WalletToken {
    if (this.feeToken === null)
      throw new ClientError(
        "CONFIG",
        "this wallet was opened without exits that take a fee, and nothing was sent",
      );
    return this.feeToken;
  }

  #agreed(maxFee: bigint): bigint {
    this.#exitsToken();
    if (maxFee <= 0n)
      throw new ClientError("BAD_INPUT", "the amount must be above 0");
    const fee = this.#options.fee ?? FEE;
    if (fee > maxFee)
      throw new ClientError(
        "FEE_TOO_HIGH",
        `the exit asks ${fee}, more than the ${maxFee} agreed to, and nothing was sent; ask for its fee again`,
        { maxFee: maxFee.toString() },
      );
    return fee;
  }

  #paidOut(token: string, amount: bigint, recipient: string) {
    const { address, decimals } = this.#token(token);
    const instant = this.#options.instant ?? 1_250;
    if (amount <= parseUnits(String(instant), decimals))
      return { status: "paid" } as const;
    const releaseAt = BigInt(Math.floor(Date.now() / 1000) + QUEUE_SECONDS);
    return {
      status: "queued",
      until: new Date(Number(releaseAt) * 1000),
      payout: {
        queue: ACCOUNT,
        id: 0n,
        asset: address,
        recipient,
        value: amount,
        releaseAt,
      },
    } as const;
  }

  async pending(): Promise<PendingAction | null> {
    await this.#pause();
    this.#failReading();
    const open = this.#waiting;
    if (open === null) return null;
    const { call, txHash, expiresAt, status, fee } = open;
    if (status === "waiting") return { call, txHash, status, expiresAt };
    this.#waiting = null;
    if (status === "expired") return { call, txHash, status };
    this.#land(open);
    return {
      call,
      txHash,
      status,
      payout: null,
      ...(fee === undefined ? {} : { fee }),
    };
  }

  async sendPending(): Promise<Sent & Partial<PaidFee>> {
    const open = this.#waiting;
    if (open === null)
      throw new ClientError("CHAIN_STATE", "no action is waiting");
    if (this.#account === null && open.fee === undefined)
      throw told("NO_ACCOUNT");
    if (open.status !== "waiting") {
      this.#waiting = null;
      if (open.status === "expired")
        throw new ClientError("CHAIN_STATE", "no action is waiting");
      this.#land(open);
      throw earlier(open.txHash);
    }
    await this.#step({ step: "confirming", action: "transfer" });
    this.#waiting = null;
    this.#land(open);
    const { txHash, fee } = open;
    return { txHash, transactions: 1, ...(fee === undefined ? {} : { fee }) };
  }

  #land({ symbol, by, fee }: Pick<Waiting, "symbol" | "by" | "fee">): void {
    this.#add(symbol, by);
    if (fee !== undefined && this.feeToken !== null)
      this.#add(this.feeToken.symbol, -fee);
  }

  #add(symbol: string, by: bigint): void {
    this.#holds.set(symbol, (this.#holds.get(symbol) ?? 0n) + by);
  }

  #token(named: string): WalletToken {
    const token = this.tokens.find(
      (t) =>
        t.symbol === named || t.address.toLowerCase() === named.toLowerCase(),
    );
    if (token === undefined)
      throw new ClientError("BAD_INPUT", `this wallet knows no token ${named}`);
    return token;
  }

  #failReading(): void {
    const next = this.#next;
    if (next === null || next === "open" || !READING.has(next.code)) return;
    this.#next = null;
    throw told(next.code, next.context);
  }

  async #step(at: WalletProgress): Promise<void> {
    this.#options.progress?.(at);
    await this.#pause();
  }

  async #pause(): Promise<void> {
    await new Promise((resolve) =>
      setTimeout(resolve, this.#options.stepMs ?? 600),
    );
  }

  /** Runs a call through the steps the wallet takes; `change` checks it and says what it does to the balance. */
  async #send(
    call: "shield" | "pay" | "cashOut",
    token: string,
    amount: bigint,
    change: (token: WalletToken) => bigint,
    fee?: bigint,
  ): Promise<Sent> {
    const before = this.#waiting;
    if (!this.#running && before !== null && before.status !== "waiting") {
      this.#waiting = null;
      if (before.status === "landed") {
        this.#land(before);
        if (before.call === call) throw earlier(before.txHash);
      }
    }
    if (this.#running || this.#waiting !== null)
      throw new ClientError(
        "ACTION_OPEN",
        this.#running
          ? "another call is running; wait for it to finish"
          : "an action sent earlier may still land; wait until it shows",
        this.#waiting === null
          ? {}
          : {
              action: ACTIONS[this.#waiting.call as keyof typeof ACTIONS],
              expiry: Math.floor(
                this.#waiting.expiresAt.getTime() / 1000,
              ).toString(),
              txHash: this.#waiting.txHash,
            },
      );
    if (
      this.#account === null &&
      (call === "shield" || (fee === undefined && this.spendsBy === "wallet"))
    )
      throw told("NO_ACCOUNT");
    this.#running = true;
    try {
      const t = this.#token(token);
      if (amount <= 0n)
        throw new ClientError("BAD_INPUT", "the amount must be above 0");
      const by = change(t);
      const held = this.#holds.get(t.symbol) ?? 0n;
      const of = this.feeToken;
      const inFee = of === null ? 0n : (this.#holds.get(of.symbol) ?? 0n);
      if (
        held + by < 0n ||
        (fee !== undefined && inFee + (of === t ? by : 0n) < fee)
      )
        throw new ClientError(
          "INSUFFICIENT_FUNDS",
          `the wallet holds less ${t.symbol} than that`,
          { held: held.toString(), needed: amount.toString() },
        );
      const action = ACTIONS[call];
      const { spendsBy } = this;
      const sender = fee === undefined ? spendsBy : "exit";
      await this.#step({ step: "reading" });
      if (call === "shield") await this.#step({ step: "approving" });
      const why = call === "shield" ? null : this.#preparing;
      if (why !== null) {
        this.#preparing = null;
        await this.#step({ step: "preparing", why });
        await this.#step({ step: "saving-root" });
        const step =
          why === "restored" || why === "fee"
            ? "split"
            : why === "merging"
              ? "join"
              : "transfer";
        await this.#step({ step: "proving", action: step });
        await this.#step({ step: "sending", action: step, by: spendsBy });
        await this.#step({ step: "confirming", action: step });
      }
      await this.#step({ step: "proving", action });
      if (fee !== undefined && of !== null)
        await this.#step({ step: "fee", token: of.address, amount: fee });
      await this.#step({
        step: "sending",
        action,
        by: call === "shield" ? "wallet" : sender,
      });
      const next = this.#next;
      this.#next = null;
      const txHash = hash();
      if (next === "open") {
        const expiresAt = new Date(Date.now() + LIFETIME_MS);
        this.#waiting = {
          call,
          txHash,
          expiresAt,
          symbol: t.symbol,
          by,
          ...(fee === undefined ? {} : { fee }),
          status: "waiting",
        };
        throw new ClientError(
          "UNCONFIRMED",
          `it was sent and has not shown on chain yet. It lands by ${expiresAt.toISOString()} or not at all`,
          { txHash },
        );
      }
      if (next !== null) throw told(next.code, next.context);
      await this.#step({ step: "confirming", action });
      this.#land({
        symbol: t.symbol,
        by,
        ...(fee === undefined ? {} : { fee }),
      });
      return {
        txHash,
        transactions: call === "shield" ? 2 : why === null ? 1 : 4,
      };
    } finally {
      this.#running = false;
    }
  }
}

export * from "../client/errors.js";
export type * from "../client/wallet.js";
