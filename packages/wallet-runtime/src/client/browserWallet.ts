import { JsonRpcProvider, Network } from "ethers";
import { SeedError, SeedRoot } from "@hisoka/wallets/keys";
import { BrowserStore, holdWallet } from "../store/browserStore.js";
import { walletIdOf } from "../store/sealedStore.js";
import type { PaidRoute } from "../submit/paid.js";
import type { SubmitterPort } from "../submit/ports.js";
import type {
  AccountSigner,
  ClientHistorySource,
  ClientProvider,
  ClientProver,
} from "./client.js";
import { DEFAULT_LOG_SPAN } from "./config.js";
import { ClientError } from "./errors.js";
import type { PoolRows } from "./history.js";
import type { HowlNetwork } from "./networks.js";
import { tidyPhrase } from "./phrase.js";
import { HowlWallet, type WalletProgress } from "./wallet.js";

/** How often a page's wallet looks for its receipt, and how long before it says the result is open. */
const RECEIPT_POLL_MS = 3_000;
const RECEIPT_TIMEOUT_MS = 180_000;
/** Nodes the page brings may sit behind a mixnet, where one answer can take 25 seconds. */
const LENT_NODE_TIMEOUT_MS = 30_000;

export interface BrowserWalletOptions {
  readonly network: HowlNetwork;
  readonly phrase: string;
  readonly prover: ClientProver;
  /** Nodes to read from instead of the network's, the first before the spare: for example the Nox transport's. */
  readonly nodes?: readonly [ClientProvider, ClientProvider?];
  /** The public account; `wallet.connect` names or changes it later. */
  readonly signer?: AccountSigner;
  /** Sends payments and cash outs for the wallet, for example the Nox relayer. */
  readonly submitter?: SubmitterPort;
  /** Exits that land payments and cash outs for a fee from another note, for example the Nox mesh's (`meshExits`). */
  readonly paid?: PaidRoute;
  /** Serves the pool's rows privately, for example Raven. */
  readonly history?: ClientHistorySource;
  /** The pool's older rows, for example a file the page serves (`scripts/pool-rows.mjs` writes it). */
  readonly rows?: () => Promise<PoolRows>;
  readonly progress?: (at: WalletProgress) => void;
  /** Plain lines for a console; never a secret. */
  readonly log?: (line: string) => void;
}

export interface BrowserWallet {
  readonly wallet: HowlWallet;
  /** Lets another tab open the wallet. A closed tab does the same by itself. */
  close(): void;
}

/**
 * Opens the wallet of `phrase` in this browser and keeps the phrase sealed here, so a reload finds it. One tab holds a
 * wallet at a time. A browser that keeps another wallet refuses until that one is forgotten.
 */
export async function openBrowserWallet(
  options: BrowserWalletOptions,
): Promise<BrowserWallet> {
  const {
    network,
    prover,
    nodes,
    signer,
    submitter,
    paid,
    history,
    rows,
    progress,
    log,
  } = options;
  const phrase = tidyPhrase(options.phrase);
  let seed: SeedRoot;
  try {
    seed = await SeedRoot.fromMnemonic(phrase);
  } catch (cause) {
    if (!(cause instanceof SeedError)) throw cause;
    throw new ClientError(
      "BAD_INPUT",
      "those words are no recovery phrase; check the spelling and the order",
      {},
      cause,
    );
  }
  const release = await holdWallet(await walletIdOf(await seed.stateKey()));
  let store: BrowserStore | null = null;
  try {
    store = await BrowserStore.open();
    await store.savePhrase(phrase);
    const chain = Network.from(network.config.chainId);
    const [first, spare] =
      nodes ??
      network.rpcUrls.map(
        (url) => new JsonRpcProvider(url, chain, { staticNetwork: chain }),
      );
    const wallet = await HowlWallet.open({
      provider: first,
      ...(spare === undefined ? {} : { spare }),
      ...(nodes === undefined ? {} : { nodeTimeoutMs: LENT_NODE_TIMEOUT_MS }),
      config: network.config,
      tokens: network.tokens,
      seed,
      prover,
      store,
      logSpan: DEFAULT_LOG_SPAN,
      receiptPollMs: RECEIPT_POLL_MS,
      receiptTimeoutMs: RECEIPT_TIMEOUT_MS,
      log: log ?? (() => undefined),
      ...(signer === undefined ? {} : { signer }),
      ...(submitter === undefined ? {} : { submitter }),
      ...(paid === undefined ? {} : { paid }),
      ...(history === undefined ? {} : { history }),
      ...(rows === undefined ? {} : { rows }),
      ...(progress === undefined ? {} : { progress }),
    });
    const held = store;
    return {
      wallet,
      close: () => {
        held.close();
        release();
      },
    };
  } catch (cause) {
    store?.close();
    release();
    throw cause;
  }
}
