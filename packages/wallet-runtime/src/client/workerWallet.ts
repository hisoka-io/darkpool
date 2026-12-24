import { BrowserProvider, Network } from "ethers";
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
  "estimateFee",
  "payWithFee",
  "cashOutWithFee",
  "pending",
  "sendPending",
] as const;
type WorkerCall = (typeof WORKER_CALLS)[number];

/** The page's public account, reached from the worker: the page signs, and its node carries what it sends. */
function pageAccount(
  address: string,
  page: Link,
  chainId: bigint,
): AccountSigner {
  const network = Network.from(chainId);
  const provider = new BrowserProvider(
    {
      request: ({ method, params }) =>
        page.ask("rpc", address, method, params ?? []),
    },
    network,
    // Asked for by the wallet before it sends. ethers would ask before every request, and wait without end for an
    // account that missed the first one.
    { staticNetwork: network },
  );
  return {
    provider,
    getAddress: () => Promise.resolve(address),
    sendTransaction: async (tx) => ({
      hash: (await page.ask("send", address, tx)) as string,
    }),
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
    await wallet.connect(
      address === null ? null : pageAccount(address, page, wallet.chainId),
    );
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
        const { tokens, spendsBy, feeToken } = opened.wallet;
        return { tokens, spendsBy, feeToken };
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
