import type { AccountSigner, ClientProvider } from "./client.js";
import { ClientError } from "./errors.js";
import { HEARTBEAT, link, type Port } from "./link.js";
import { sendFrom } from "./sendFrom.js";
import type {
  CashedOut,
  FeeEstimate,
  PaidFee,
  PendingAction,
  Sent,
  WalletBalance,
  WalletCalls,
  WalletProgress,
} from "./wallet.js";

/** What the page needs of a `Worker`. */
export interface WalletWorker extends Port {
  terminate(): void;
  addEventListener(
    type: "message",
    listener: (event: { readonly data: unknown }) => void,
  ): void;
  addEventListener(
    type: "error",
    listener: (event: { readonly message?: string }) => void,
  ): void;
}

export interface PageWalletOptions {
  /** A worker whose script calls `serveWallet`. */
  readonly worker: WalletWorker;
  readonly phrase: string;
  /** The public account; `connect` names or changes it later. */
  readonly signer?: AccountSigner;
  readonly progress?: (at: WalletProgress) => void;
  /** How the page tells a dead worker; `HEARTBEAT` unless set. */
  readonly heartbeat?: { readonly everyMs: number; readonly silentMs: number };
}

/** How long `close` waits for the worker before it ends it. */
const CLOSE_MS = 5_000;

/** The wallet as a page holds it: every call runs in the worker, and the page's part is its public account. */
export interface PageWallet extends WalletCalls {
  /** Closes the wallet and its worker, so another tab can open it. */
  close(): Promise<void>;
}

/** Opens the wallet of `phrase` in `worker`. The worker is this wallet's own: it ends with it. */
export async function openPageWallet(
  options: PageWalletOptions,
): Promise<PageWallet> {
  const { worker, phrase, progress } = options;
  // By address: an action already running goes on with the account it began with when the page connects another.
  const signers = new Map<string, AccountSigner>();
  const named = (address: unknown): AccountSigner => {
    const signer = signers.get(address as string);
    if (signer === undefined)
      throw new ClientError("NO_ACCOUNT", "no public account is connected");
    return signer;
  };
  const answer = async (
    name: string,
    args: readonly unknown[],
  ): Promise<unknown> => {
    switch (name) {
      case "progress":
        progress?.(args[0] as WalletProgress);
        return null;
      case "send":
        return sendFrom(
          named(args[0]),
          args[1] as Parameters<AccountSigner["sendTransaction"]>[0],
        );
      case "rpc": {
        const node = named(args[0]).provider as ClientProvider | null;
        if (typeof node?.send !== "function")
          throw new ClientError(
            "CONFIG",
            "the public account has no node of its own; connect one from a browser wallet",
          );
        return node.send(args[1] as string, args[2] as unknown[]);
      }
      default:
        throw new ClientError("CONFIG", `the page has no answer for ${name}`);
    }
  };
  const stopped = (why: string): string =>
    `the wallet's worker stopped (${why}); reload the page. What was sent before stays known to the wallet`;
  // Ended with its last call: a worker left alone keeps the wallet's lock, and no other could open it.
  const close = (why: string): void => {
    worker.terminate();
    wallet.break(new ClientError("CONFIG", why));
  };
  const wallet = link(worker, answer, {
    ...(options.heartbeat ?? HEARTBEAT),
    lost: () => close(stopped("it does not answer")),
  });
  worker.addEventListener("error", ({ message }) =>
    close(stopped(message ?? "no reason given")),
  );
  let account: string | null = null;
  let connects = 0;
  const connect = async (next: AccountSigner | null): Promise<void> => {
    const turn = ++connects;
    const address = next === null ? null : await next.getAddress();
    // The last call decides, however long an earlier one's account took.
    if (turn !== connects) return;
    if (next !== null && address !== null) signers.set(address, next);
    const connected = (await wallet.ask("connect", address)) as string | null;
    if (turn === connects) account = connected;
  };
  try {
    const { tokens, spendsBy, feeToken } = (await wallet.ask(
      "open",
      phrase,
    )) as Pick<WalletCalls, "tokens" | "spendsBy" | "feeToken">;
    if (options.signer !== undefined) await connect(options.signer);
    return {
      tokens,
      spendsBy,
      feeToken,
      get account() {
        return account;
      },
      connect,
      newAddress: () => wallet.ask("newAddress") as Promise<string>,
      balance: () => wallet.ask("balance") as Promise<WalletBalance>,
      shield: (token, amount) =>
        wallet.ask("shield", token, amount) as Promise<Sent>,
      pay: (token, amount, to) =>
        wallet.ask("pay", token, amount, to) as Promise<Sent>,
      cashOut: (token, amount, to) =>
        wallet.ask("cashOut", token, amount, to) as Promise<CashedOut>,
      estimateFee: (call) =>
        wallet.ask("estimateFee", call) as Promise<FeeEstimate>,
      payWithFee: (token, amount, to, maxFee) =>
        wallet.ask("payWithFee", token, amount, to, maxFee) as Promise<
          Sent & PaidFee
        >,
      cashOutWithFee: (token, amount, to, maxFee) =>
        wallet.ask("cashOutWithFee", token, amount, to, maxFee) as Promise<
          CashedOut & PaidFee
        >,
      pending: () => wallet.ask("pending") as Promise<PendingAction | null>,
      sendPending: () =>
        wallet.ask("sendPending") as Promise<Sent & Partial<PaidFee>>,
      close: async () => {
        await Promise.race([
          wallet.ask("close").catch(() => undefined),
          new Promise((resolve) => setTimeout(resolve, CLOSE_MS)),
        ]);
        close("the wallet is closed");
      },
    };
  } catch (cause) {
    close("the wallet did not open");
    throw cause;
  }
}
