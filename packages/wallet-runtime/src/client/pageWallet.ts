import type { AccountSigner, ClientProvider } from "./client.js";
import { ClientError } from "./errors.js";
import { link, type Port } from "./link.js";
import type {
  CashedOut,
  PendingAction,
  Sent,
  WalletBalance,
  WalletCalls,
  WalletProgress,
  WalletToken,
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
}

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
  const wallet = link(worker, async (name, args) => {
    switch (name) {
      case "progress":
        progress?.(args[0] as WalletProgress);
        return null;
      case "send":
        return (
          await named(args[0]).sendTransaction(
            args[1] as Parameters<AccountSigner["sendTransaction"]>[0],
          )
        ).hash;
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
  });
  const close = (why: string): void => {
    worker.terminate();
    wallet.break(new ClientError("CONFIG", why));
  };
  // A browser can keep a page the user left, with its worker and the wallet's lock; no other tab could open the wallet.
  globalThis.addEventListener?.("pagehide", () =>
    close("the wallet closed when the page was left; reload the page"),
  );
  worker.addEventListener("error", ({ message }) =>
    wallet.break(
      new ClientError(
        "CONFIG",
        `the wallet's worker stopped (${message ?? "no reason given"}); reload the page. What was sent before stays known to the wallet`,
      ),
    ),
  );
  let account: string | null = null;
  const connect = async (next: AccountSigner | null): Promise<void> => {
    const address = next === null ? null : await next.getAddress();
    if (next !== null && address !== null) signers.set(address, next);
    account = (await wallet.ask("connect", address)) as string | null;
  };
  try {
    const { tokens, spendsBy } = (await wallet.ask("open", phrase)) as {
      tokens: readonly WalletToken[];
      spendsBy: WalletCalls["spendsBy"];
    };
    if (options.signer !== undefined) await connect(options.signer);
    return {
      tokens,
      spendsBy,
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
      pending: () => wallet.ask("pending") as Promise<PendingAction | null>,
      sendPending: () => wallet.ask("sendPending") as Promise<Sent>,
      close: async () => {
        await wallet.ask("close");
        close("the wallet is closed");
      },
    };
  } catch (cause) {
    close("the wallet did not open");
    throw cause;
  }
}
