/**
 * A stand-in for the wallet with the same calls, for building a page's screens offline: balances live in memory, no
 * chain, no proofs, no keys. `fail` makes the next call end in an error of your choice, and `leaveOpen` makes its
 * result stay unknown, so every screen can be reached.
 */
import { getAddress, isAddress, parseUnits } from "ethers";
import type { AccountSigner } from "../client/client.js";
import { ClientError, type ClientErrorCode } from "../client/errors.js";
import { HOWL_SEPOLIA } from "../client/networks.js";
import type {
  ActionCall,
  CashedOut,
  PendingAction,
  Sent,
  WalletBalance,
  WalletCalls,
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
  readonly progress?: (at: WalletProgress) => void;
}

const ACCOUNT = "0x000000000000000000000000000000000000dEaD";
const QUEUE_SECONDS = 86_400;
const LIFETIME_MS = 1_800_000;
const DEPOSIT_CAP = 1_000;
const CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";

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
  readonly status: "waiting" | "landed" | "expired";
}

export class FakeWallet implements WalletCalls {
  readonly tokens: readonly WalletToken[];
  readonly spendsBy: "wallet" | "relayer";
  #account: string | null;
  readonly #holds = new Map<string, bigint>();
  readonly #options: FakeWalletOptions;
  #block = 1;
  #running = false;
  #next: ClientErrorCode | "open" | null = null;
  #waiting: Waiting | null = null;

  constructor(options: FakeWalletOptions = {}) {
    this.#options = options;
    this.tokens = options.tokens ?? HOWL_SEPOLIA.tokens;
    this.spendsBy = options.spendsBy ?? "relayer";
    this.#account = options.account === undefined ? ACCOUNT : options.account;
    for (const t of this.tokens)
      this.#holds.set(t.symbol, options.holds?.[t.symbol] ?? 0n);
  }

  get account(): string | null {
    return this.#account;
  }

  /** The next call that sends rejects with `code`. */
  fail(code: ClientErrorCode): void {
    this.#next = code;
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
    await this.#step({ step: "reading" });
    return `hiso1${random(260, CHARSET)}`;
  }

  async balance(): Promise<WalletBalance> {
    await this.#step({ step: "reading" });
    return {
      block: ++this.#block,
      servedBy: "logs",
      tokens: this.tokens.map((t) => {
        const total = this.#holds.get(t.symbol) ?? 0n;
        return { ...t, total, inOneTransaction: total };
      }),
    };
  }

  shield(token: string, amount: bigint): Promise<Sent> {
    return this.#send("shield", token, amount, (t) => {
      if (this.#account === null)
        throw new ClientError("NO_ACCOUNT", "connect a public account first");
      if (amount > parseUnits(String(DEPOSIT_CAP), t.decimals))
        throw new ClientError(
          "ABOVE_LIMIT",
          `one deposit carries at most ${DEPOSIT_CAP} ${t.symbol}`,
          { limit: "deposit" },
        );
      return amount;
    });
  }

  pay(token: string, amount: bigint, to: string): Promise<Sent> {
    return this.#send("pay", token, amount, () => {
      if (!/^hiso1[a-z0-9]{100,}$/.test(to.trim()))
        throw new ClientError("BAD_INPUT", "that is no payment address");
      return -amount;
    });
  }

  async cashOut(token: string, amount: bigint, to: string): Promise<CashedOut> {
    let recipient = "";
    const sent = await this.#send("cashOut", token, amount, () => {
      if (!isAddress(to.trim()))
        throw new ClientError("BAD_INPUT", "that is no public address");
      recipient = getAddress(to.trim());
      return -amount;
    });
    const { address, decimals } = this.#token(token);
    const instant = this.#options.instant ?? 1_250;
    if (amount <= parseUnits(String(instant), decimals))
      return { ...sent, status: "paid" };
    const releaseAt = BigInt(Math.floor(Date.now() / 1000) + QUEUE_SECONDS);
    return {
      ...sent,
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
    };
  }

  async pending(): Promise<PendingAction | null> {
    await this.#step({ step: "reading" });
    const open = this.#waiting;
    if (open === null) return null;
    const { call, txHash, expiresAt, status } = open;
    if (status === "waiting") return { call, txHash, status, expiresAt };
    this.#waiting = null;
    if (status === "expired") return { call, txHash, status };
    this.#add(open.symbol, open.by);
    return { call, txHash, status, payout: null };
  }

  async sendPending(): Promise<Sent> {
    const open = this.#waiting;
    if (open === null)
      throw new ClientError("CHAIN_STATE", "no action is waiting");
    await this.#step({ step: "confirming", action: "transfer" });
    this.#waiting = null;
    this.#add(open.symbol, open.by);
    return { txHash: open.txHash, transactions: 1 };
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

  async #step(at: WalletProgress): Promise<void> {
    this.#options.progress?.(at);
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
  ): Promise<Sent> {
    if (this.#running || this.#waiting !== null)
      throw new ClientError(
        "ACTION_OPEN",
        this.#running
          ? "another call is running; wait for it to finish"
          : "an action sent earlier may still land; wait until it shows",
      );
    this.#running = true;
    try {
      const t = this.#token(token);
      if (amount <= 0n)
        throw new ClientError("BAD_INPUT", "the amount must be above 0");
      const by = change(t);
      const held = this.#holds.get(t.symbol) ?? 0n;
      if (held + by < 0n)
        throw new ClientError(
          "INSUFFICIENT_FUNDS",
          `the wallet holds less ${t.symbol} than that`,
          { held: held.toString(), needed: amount.toString() },
        );
      const action = (
        { shield: "deposit", pay: "transfer", cashOut: "withdraw" } as const
      )[call];
      const { spendsBy } = this;
      await this.#step({ step: "reading" });
      if (call === "shield") await this.#step({ step: "approving" });
      await this.#step({ step: "proving", action });
      await this.#step({
        step: "sending",
        action,
        by: call === "shield" ? "wallet" : spendsBy,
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
          status: "waiting",
        };
        throw new ClientError(
          "UNCONFIRMED",
          `it was sent and has not shown on chain yet. It lands by ${expiresAt.toISOString()} or not at all`,
          { txHash },
        );
      }
      if (next !== null)
        throw new ClientError(next, "the stand-in was told to fail here");
      await this.#step({ step: "confirming", action });
      this.#add(t.symbol, by);
      return { txHash, transactions: call === "shield" ? 2 : 1 };
    } finally {
      this.#running = false;
    }
  }
}

export * from "../client/errors.js";
export type * from "../client/wallet.js";
