import { BrowserProvider } from "ethers";
import type { AccountSigner } from "./client.js";
import { ClientError } from "./errors.js";
import { type Link, link, type Port } from "./link.js";
import type { HowlWallet, WalletProgress } from "./wallet.js";

/** What the page asks of its worker: the wallet's calls, and `open` and `close` around them. */
export const WORKER_CALLS = [
  "newAddress",
  "balance",
  "shield",
  "pay",
  "cashOut",
  "pending",
  "sendPending",
] as const;
type WorkerCall = (typeof WORKER_CALLS)[number];

/** How often the worker asks the page's node whether a transaction has landed. */
const RECEIPT_LOOK_MS = 1_000;

/** The page's public account, reached from the worker: the page signs, and its node carries what it sends. */
function pageAccount(address: string, page: Link): AccountSigner {
  const provider = new BrowserProvider(
    {
      request: ({ method, params }) =>
        page.ask("rpc", address, method, params ?? []),
    },
    "any",
  );
  provider.pollingInterval = RECEIPT_LOOK_MS;
  return {
    provider,
    getAddress: () => Promise.resolve(address),
    sendTransaction: async (tx) => {
      const hash = (await page.ask("send", address, tx)) as string;
      return {
        hash,
        wait: (confirms, timeoutMs) =>
          provider.waitForTransaction(hash, confirms, timeoutMs),
      };
    },
  };
}

/** How a worker opens the wallet the page asks for. */
export type OpenInWorker = (ask: {
  readonly phrase: string;
  readonly progress: (at: WalletProgress) => void;
}) => Promise<{ readonly wallet: HowlWallet; close(): void }>;

/**
 * Runs the wallet in this worker for the page that made it: call it once, at the top of the worker's script, with
 * `open` calling `openBrowserWallet`. Restoring and hashing then never hold up the page. The page keeps its public
 * account and answers for it; the prover, the relayer and the private source are made here, inside `open`.
 */
export function serveWallet(open: OpenInWorker, port: Port): void {
  let opened: Awaited<ReturnType<OpenInWorker>> | null = null;
  const running = (): Awaited<ReturnType<OpenInWorker>> => {
    if (opened === null)
      throw new ClientError("CONFIG", "the worker holds no open wallet");
    return opened;
  };
  const connect = async (address: string | null): Promise<string | null> => {
    const { wallet } = running();
    await wallet.connect(address === null ? null : pageAccount(address, page));
    return wallet.account;
  };
  const page = link(port, async (name, args) => {
    switch (name) {
      case "open": {
        if (opened !== null)
          throw new ClientError("CONFIG", "the worker's wallet is open");
        opened = await open({
          phrase: args[0] as string,
          // A page whose listener fails still gets its payment made.
          progress: (at) => {
            page.ask("progress", at).catch(() => undefined);
          },
        });
        const { tokens, spendsBy } = opened.wallet;
        return { tokens, spendsBy };
      }
      case "connect":
        return connect(args[0] as string | null);
      case "close":
        opened?.close();
        opened = null;
        return null;
      default: {
        const { wallet } = running();
        if (!WORKER_CALLS.includes(name as WorkerCall))
          throw new ClientError("CONFIG", `the wallet has no call ${name}`);
        return (
          wallet[name as WorkerCall] as (
            ...a: readonly unknown[]
          ) => Promise<unknown>
        ).apply(wallet, [...args]);
      }
    }
  });
}
