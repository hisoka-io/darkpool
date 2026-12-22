/**
 * A wallet client on one pool: every action reads the pool's history from its logs, restores the wallet from the seed
 * against it, assembles the action with the wallet package, proves it with the prover and lands it from the wallet's
 * own account or through a relayer. The seed and the chain give back every note, address, deposit lane and keystore
 * account, in every keystore the pool trusted, so a wiped device is the same client.
 *
 * Four things the chain cannot tell it live in `ClientDeps.store`: the addresses it gave out, the payments it built,
 * its deposit counters and the action in flight. Without a store they last as long as the session.
 */
import {
  Contract,
  getAddress,
  hexlify,
  toBeHex,
  type Provider,
  type TransactionReceipt,
  ZeroAddress,
  ZeroHash,
} from "ethers";
import { Fr } from "@aztec/foundation/fields";
import { parseDeploymentRef } from "@hisoka/howl-protocol";
import {
  addressGenerationKey,
  type AddressGenerationKey,
  incomingViewingKey,
  type IssuedAddress,
  type PaymentAddress,
  PaymentAttemptLog,
  registerKeystoreAccount,
  SCAN_GAP,
  ScanGapError,
  type SeedRoot,
  type SpendingKey,
} from "@hisoka/wallets/keys";
import { KS_DEPTH, type KeystoreTree } from "@hisoka/wallets/keystore";
import { assetId } from "@hisoka/wallets/note";
import {
  baseKeystore,
  ComplianceKeyRing,
  DepositLane,
  type DepositReservation,
  issueAddress,
  keystoreTreeOf,
  laneAfterSeedRestore,
  type PoolHistory,
  type RestoredAccount,
  type RestoredKeystoreAccount,
  type RestoredNote,
  restoreAccount,
} from "@hisoka/wallets/state";
import {
  assembleDeposit,
  assembleJoin,
  assembleSplit,
  assembleTransfer,
  assembleWithdraw,
  type BoundContextWords,
  type DepositWitness,
  type JoinWitness,
  type KeystoreView,
  type PoolBinding,
  type SpendChainView,
  type SplitWitness,
  type TransferWitness,
  type WithdrawWitness,
} from "@hisoka/wallets/tx";
import type { AffinePoint } from "@hisoka/wallets/note";
import { DARK_POOL_INTERFACE } from "../abi.js";
import { MemoryStore } from "../store/memoryStore.js";
import {
  prefixed,
  runtimeKey,
  type RuntimeStore,
} from "../store/runtimeStore.js";
import { SealedStore, walletIdOf } from "../store/sealedStore.js";
import { DirectSubmitter, NEW_STORAGE_GAS } from "../submit/direct.js";
import { isDeclined, revertData } from "../submit/refusals.js";
import { type PoolStatement, preparePoolCall } from "../submit/poolCall.js";
import type { SubmissionOutcome, SubmitterPort } from "../submit/ports.js";
import {
  ACTION_LIFETIME_BLOCKS,
  ACTION_LIFETIME_S,
  CLOCK_DRIFT_S,
  EXPIRY_GRID_S,
  EXPIRY_MARGIN_S,
  GAS_MARGIN_PERCENT,
  HISTORY_READS,
  LOOKS_AFTER,
  OWN_NODE_TIMEOUT_MS,
  type PoolConfig,
  RACE_ATTEMPTS,
  REORG_BLOCKS,
  SOURCE_TIMEOUT_MS,
  ROWS_TIMEOUT_MS,
  SOURCE_TRAIL_BLOCKS,
  TRAILING_READS,
} from "./config.js";
import { nodeReason } from "../errors.js";
import { ClientError } from "./errors.js";
import {
  type CheckedHistory,
  CheckedReader,
  type HistorySource,
  NodeLogs,
  type NoteTree,
  type PoolRows,
  shortReason,
} from "./history.js";
import { PoolLimits } from "./limits.js";
import { ReadNodes } from "./nodes.js";
import { landingIn } from "./landing.js";
import { sendFrom } from "./sendFrom.js";
import {
  type Landing,
  type News,
  type OpenAction,
  WalletRows,
} from "./rows.js";

const KEYSTORE_ABI = [
  "function register(bytes proof, bytes32[] publicInputs)",
  "function currentRoot() view returns (bytes32)",
];
const POOL_EXIT_ABI = [
  "function exitState() view returns (uint256 hardPausedUntil, uint256 nextHardPauseAt, uint256 pauseEpoch, uint256 kernelSunsetAt, bool kernelFrozen, uint256 closureEndsAt, uint256 suspendedExits)",
];
const ERC20_ABI = [
  "function allowance(address owner, address spender) view returns (uint256)",
  "function balanceOf(address account) view returns (uint256)",
  "function approve(address spender, uint256 value) returns (bool)",
];

/** A proof and its statement, word for word as the circuit's public inputs. */
export interface ProvedStatement {
  readonly proof: Uint8Array;
  readonly publicInputs: string[];
}

/**
 * Proving, injected so the runtime stays free of bb.js: the embedder wires `@hisoka/prover` (or a remote prover it
 * trusts with the witness) to these.
 */
export interface ClientProver {
  deposit(witness: DepositWitness): Promise<ProvedStatement>;
  transfer(witness: TransferWitness): Promise<ProvedStatement>;
  split(witness: SplitWitness): Promise<ProvedStatement>;
  join(witness: JoinWitness): Promise<ProvedStatement>;
  withdraw(witness: WithdrawWitness): Promise<ProvedStatement>;
  /** Needed only to register a keystore account; a browser wallet leaves it out. */
  keystoreRegister?(inputs: {
    readonly slot: bigint;
    readonly path: readonly bigint[];
    readonly accSecret: bigint;
    readonly spendKey: AffinePoint;
  }): Promise<ProvedStatement>;
}

/** A provider that also passes raw JSON-RPC requests through (the direct submitter's simulation). */
export type ClientProvider = Provider & {
  send(method: string, params: unknown[]): Promise<unknown>;
};

/** What a client is doing, for a progress line. Never a secret. */
export type ClientProgress =
  | { readonly step: "reading" }
  | { readonly step: "saving-root" }
  | { readonly step: "approving" }
  | { readonly step: "proving"; readonly action: PoolStatement }
  | {
      readonly step: "sending";
      readonly action: PoolStatement;
      readonly by: "wallet" | "relayer";
    }
  | { readonly step: "confirming"; readonly action: PoolStatement };

/** The history source the client takes: it hands back what the client's own reader and restore made. */
export type ClientHistorySource = HistorySource<CheckedHistory, SourceView>;

/** What a history source hears of a restore: the rows it still has to fill in, and none of the wallet's notes. */
export interface SourceView {
  readonly heldApart: readonly {
    readonly leafIndex: bigint;
    readonly reason: string;
  }[];
}

/** What the client uses of a public account; an ethers `Signer` is one. */
export interface AccountSigner {
  readonly provider: Provider | null;
  getAddress(): Promise<string>;
  sendTransaction(tx: {
    readonly to: string;
    readonly data: string;
    readonly chainId: bigint;
    readonly gasLimit?: bigint;
  }): Promise<{ readonly hash: string }>;
  /** Hands the transaction over and gives its hash at once (an ethers `JsonRpcSigner` has it). */
  sendUncheckedTransaction?(
    tx: Parameters<AccountSigner["sendTransaction"]>[0],
  ): Promise<string>;
}

export interface ClientDeps {
  /** Reads: logs, views and block times. Never told the wallet's own account, call data or transaction hashes. */
  readonly provider: ClientProvider;
  /** A second node to read from, used when the first refuses, fails or takes too long. */
  readonly spare?: ClientProvider;
  /** The wallet's public account. It pays for shields and approvals, and for everything else when there is no
   *  `submitter`; its own provider carries what it sends. A wallet opened without one reads, receives and spends
   *  through the submitter; `connect` names or changes it later. */
  readonly signer?: AccountSigner;
  /** A relayer for spends and `checkpoint()`, so the wallet's public account does not appear beside them. */
  readonly submitter?: SubmitterPort;
  readonly config: PoolConfig;
  readonly seed: SeedRoot;
  readonly prover: ClientProver;
  /** Where the pool's log rows and the wallet's own sealed rows are kept between sessions. */
  readonly store?: RuntimeStore;
  /** The pool's older rows from a file, for a store that has none yet: a first visit then asks the node for the rest
   *  alone. Checked against the chain like the node's own, and read again from the node when they do not match. */
  readonly rows?: () => Promise<PoolRows>;
  /** Asked first on every sync; plain logs take over when it cannot serve. */
  readonly history?: ClientHistorySource;
  /** How long a node may take over one request before the spare is asked; `NODE_TIMEOUT_MS` unless set. */
  readonly nodeTimeoutMs?: number;
  /** The device's time in unix seconds; its own clock unless set. */
  readonly clock?: () => number;
  /** The widest block range one log read asks for; halved for a node that refuses it. */
  readonly logSpan: number;
  readonly receiptPollMs: number;
  readonly receiptTimeoutMs: number;
  /** Progress lines; never a secret. */
  readonly log: (line: string) => void;
  readonly progress?: (at: ClientProgress) => void;
}

/** The wallet as the chain shows it at one block. */
export interface ClientState {
  readonly block: number;
  readonly history: PoolHistory;
  /** The pool's note tree over `history`. */
  readonly tree: NoteTree;
  /** The pool's last saved root at `block`. */
  readonly saved: CheckedHistory["saved"];
  readonly restored: RestoredAccount;
  /** A note at or below this leaf was there before this store: it moves through a split or a join before it pays. */
  readonly lostThroughLeaf: bigint;
  /** Who served the rows, and why the history source did not when it was asked. */
  readonly servedBy: "raven" | "logs";
  readonly servedReason?: string;
  /** The keystore the pool's spends read at `block`. */
  readonly spendKeystore: string;
  readonly keystoreTree: KeystoreTree;
  /** The keystore the pool's spends read outside a failover, and again when one ends: the last it adopted, else the
   *  one it was initialised with. */
  readonly baseKeystore: string;
  /** While the pool reads a failover keystore: the unix time it reads the base keystore again. */
  readonly failoverUntil: bigint | null;
}

/** A note the action minted for this wallet, as the assembly built it (not as a restore read it back). */
export interface MintedForWallet {
  readonly leaf: bigint;
  readonly value: bigint;
  readonly assetId: bigint;
}

export interface LandedAction {
  readonly action: PoolStatement | "register";
  /** Read from the pool's log when a relayer sent it. */
  readonly txHash: string;
  readonly blockNumber: number;
  /** Null for a relayed action, which this wallet paid nothing for. */
  readonly gasUsed: bigint | null;
  /** The payout a withdraw booked; null when it was paid at once. */
  readonly payout: Landing["payout"];
  readonly nullifiers: readonly bigint[];
  readonly minted: readonly MintedForWallet[];
}

/** The wallet's public account and the node behind it. */
interface OwnAccount {
  readonly signer: AccountSigner;
  readonly from: string;
  readonly node: ClientProvider;
  readonly direct: DirectSubmitter;
}

/** Where an action that was handed over landed. */
type Handed = Pick<
  LandedAction,
  "txHash" | "blockNumber" | "gasUsed" | "payout"
>;

/** What is known of an action whose result was open. */
export type SettledAction =
  | { readonly now: "open"; readonly action: OpenAction }
  | { readonly now: "expired"; readonly action: OpenAction }
  | {
      readonly now: "landed";
      readonly action: OpenAction;
      readonly landing: Landing;
    };

interface SentTransaction {
  readonly txHash: string;
  readonly blockNumber: number;
  readonly gasUsed: bigint;
}

export interface RegisteredAccount extends LandedAction {
  readonly accountId: bigint;
  readonly keystore: string;
  readonly n: bigint;
  readonly slot: bigint;
}

/** How long a told result stays stored. */
const HEARD_MS = 5_000;

/** Head reads, one receipt poll apart, a sync waits for the node to reach this session's last landed block. */
const HEAD_READS = 30;

const randomSlot = (): bigint => {
  const bytes = new Uint8Array(4);
  globalThis.crypto.getRandomValues(bytes);
  const word = bytes.reduce((acc, b) => (acc << 8n) | BigInt(b), 0n);
  return word % (1n << BigInt(KS_DEPTH));
};

const pause = (ms: number): Promise<void> =>
  new Promise((resolve) => setTimeout(resolve, ms));

/** The pool's refusals that a node a block or two behind gives a good action: the saved root it proves against is not
 *  there yet. So do a node that did not answer, and a gas estimate it refuses for a call that had just passed. */
const TRAILING = new Set(["InvalidRoot", "RootTimeMismatch"]);
const trailsBehind = (o: SubmissionOutcome): boolean =>
  o.status === "not-sent" &&
  (o.stage === "gas" ||
    o.stage === "node" ||
    (o.errorName !== undefined && TRAILING.has(o.errorName)));

/** Marks a note the pool knows as spent: the caller picks the notes again from a fresh read. */
export const NOTE_SPENT = "noteSpent";

/** Marks a retry that follows a root the wallet had saved itself. */
const ROOT_SAVED = "rootSaved";

/** How a token refuses a deposit whose approval the node has not seen. */
const UNAPPROVED: ReadonlySet<string | undefined> = new Set([
  "ERC20InsufficientAllowance",
  "SafeERC20FailedOperation",
]);

/** `answer`, or a failure when it takes longer than `ms`. */
function inTime<T>(answer: Promise<T>, ms: number, what: string): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  return Promise.race([
    answer,
    new Promise<never>((_, reject) => {
      timer = setTimeout(
        () => reject(new Error(`${what}: no answer within ${ms} ms`)),
        ms,
      );
    }),
  ]).finally(() => clearTimeout(timer));
}

const lacksGas = (cause: unknown): boolean =>
  (cause as { code?: unknown } | null)?.code === "INSUFFICIENT_FUNDS" ||
  /insufficient funds/i.test(nodeReason(cause));
const noGas = (what: string, cause?: unknown): ClientError =>
  new ClientError(
    "NO_GAS",
    `${what}: your account has too little ETH for the network fee, and nothing was sent`,
    { step: what },
    cause,
  );

const outcomeText = (o: SubmissionOutcome): string =>
  `${o.status}${"detail" in o ? `: ${o.detail}` : ""}${"reason" in o ? `: ${o.reason}` : ""}`;

/** The readable start of every row this wallet keeps: the deployment and a public wallet id. */
export const walletRowPrefix = (config: PoolConfig, walletId: string): string =>
  runtimeKey(
    parseDeploymentRef({
      domain_version: 1,
      chain_id: config.chainId.toString(),
      dark_pool: config.pool.toLowerCase(),
      deployment_block: config.startBlock.toString(),
    }),
    walletId,
  );

/** The refusal to start `what` while an action sent earlier may still land. */
export const stillOpen = (what: string, open: OpenAction): ClientError =>
  new ClientError(
    "ACTION_OPEN",
    `${what}: a ${open.action} sent earlier may still land${open.txHash === null ? "" : ` (transaction ${open.txHash})`}; wait until it shows, or until ${isoTime(open.expiry)}, when the pool stops accepting it`,
    {
      action: open.action,
      expiry: open.expiry.toString(),
      ...(open.txHash === null ? {} : { txHash: open.txHash }),
    },
  );

const isoTime = (unix: bigint): string =>
  new Date(Number(unix) * 1000).toISOString();

export class HowlClient {
  readonly #deps: ClientDeps;
  readonly #spending: SpendingKey;
  readonly #gen: AddressGenerationKey;
  readonly #nodes: ReadNodes;
  readonly #reader: CheckedReader;
  /** What the pool takes and pays out, read before anything is proved. */
  readonly limits: PoolLimits;
  readonly #logs: NodeLogs;
  readonly #rows: WalletRows;
  #account: OwnAccount | null = null;
  #connects = 0;
  #attempts: PaymentAttemptLog | null = null;
  #rowsTaken = false;
  /** The highest block an action of this wallet landed in: a sync reads at least to it. */
  #landedThrough = 0;
  #issuing: Promise<unknown> = Promise.resolve();
  /** Results told in this session and still stored, by their call. */
  readonly #heard = new Map<string, News>();
  #hearing: ReturnType<typeof setTimeout> | undefined;
  /** The call whose answer the running action will give: nobody else tells it meanwhile. */
  #inHand: string | null = null;
  /** The action handed to the account now. */
  #sending: PoolStatement = "deposit";
  /** The account a caller holds on to for a row of calls. */
  #held: { readonly account: OwnAccount | null } | null = null;
  /** The action this session is running: one at a time. */
  #running: string | null = null;
  /** The account that action began with; a change of account counts from the next one. */
  #acting: OwnAccount | null = null;

  private constructor(
    deps: ClientDeps,
    spending: SpendingKey,
    gen: AddressGenerationKey,
    publicRows: RuntimeStore,
    ownRows: RuntimeStore,
  ) {
    this.#deps = deps;
    this.#spending = spending;
    this.#gen = gen;
    this.#nodes = new ReadNodes(
      deps.spare === undefined ? [deps.provider] : [deps.provider, deps.spare],
      deps.log,
      deps.nodeTimeoutMs,
    );
    this.#reader = new CheckedReader(this.#nodes, deps.config);
    this.limits = new PoolLimits(this.#nodes, deps.config);
    this.#logs = new NodeLogs(
      this.#nodes,
      deps.config,
      deps.logSpan,
      publicRows,
    );
    this.#rows = new WalletRows(ownRows);
  }

  /** Opens a session for account 0 of `deps.seed`, refusing a provider on another chain than the config's. */
  static async open(deps: ClientDeps): Promise<HowlClient> {
    const { config } = deps;
    for (const node of [deps.provider, deps.spare]) {
      if (node === undefined) continue;
      const network = await node.getNetwork();
      if (network.chainId !== config.chainId)
        throw new ClientError(
          "CONFIG",
          `the RPC serves chain ${network.chainId}, the pool config names chain ${config.chainId}`,
          {
            rpcChainId: network.chainId.toString(),
            configChainId: config.chainId.toString(),
          },
        );
    }
    const spending = await deps.seed.account(0n, null);
    const gen = addressGenerationKey(
      await incomingViewingKey(spending.fullViewingKey),
    );
    const stateKey = await deps.seed.stateKey();
    const store = deps.store ?? new MemoryStore();
    const prefix = walletRowPrefix(config, await walletIdOf(stateKey));
    const client = new HowlClient(
      deps,
      spending,
      gen,
      prefixed(store, prefix),
      await SealedStore.open(store, prefix, stateKey),
    );
    client.#landedThrough = await client.#rows.landedThrough();
    await client.connect(deps.signer ?? null);
    return client;
  }

  /** Names the public account the wallet sends from, or none. An action already running keeps the one it began with. */
  async connect(signer: AccountSigner | null): Promise<void> {
    const turn = ++this.#connects;
    if (signer === null) {
      this.#account = null;
      return;
    }
    const from = getAddress(await signer.getAddress());
    // A later call decides, however long this one's account took.
    if (turn !== this.#connects) return;
    const own = signer.provider as ClientProvider | null;
    const node = typeof own?.send === "function" ? own : this.#deps.provider;
    const { chainId } = this.#deps.config;
    this.#account = {
      signer,
      from,
      node,
      direct: new DirectSubmitter({
        rpc: (method, params) =>
          this.#ownAnswer(node.send(method, [...params]), method),
        from,
        sendTransaction: async (call) => {
          const hash = await sendFrom(signer, {
            to: call.to,
            data: call.data,
            chainId,
            ...(call.gas === undefined ? {} : { gasLimit: call.gas }),
          });
          this.#tell({ step: "confirming", action: this.#sending });
          // Before the wait for its block, which a reload may cut short.
          await this.#rows.update({ call }, { txHash: hash });
          return hash;
        },
        sender: "wallet",
        pollIntervalMs: this.#deps.receiptPollMs,
        receiptTimeoutMs: this.#deps.receiptTimeoutMs,
      }),
    };
  }

  /** The public account, or null when none is connected. */
  get account(): string | null {
    return this.#account?.from ?? null;
  }

  /** What the public account holds of `token`, asked of that account's own node. */
  async accountBalance(token: string): Promise<bigint> {
    const own = this.#own();
    await this.#requireOwnNetwork(own);
    return this.#ownAnswer(
      new Contract(getAddress(token), ERC20_ABI, own.node).getFunction(
        "balanceOf",
      )(own.from) as Promise<bigint>,
      "the account's balance",
    );
  }

  get sender(): string {
    return this.#own().from;
  }

  /** Holds on to the account connected now for a row of calls, until the returned function is called. */
  holdAccount(): () => void {
    const held = { account: this.#account };
    this.#held = held;
    return () => {
      if (this.#held === held) this.#held = null;
    };
  }

  get #next(): OwnAccount | null {
    return this.#held === null ? this.#account : this.#held.account;
  }

  #now(): bigint {
    return BigInt(this.#deps.clock?.() ?? Math.floor(Date.now() / 1000));
  }

  #own(): OwnAccount {
    const own = this.#running === null ? this.#next : this.#acting;
    if (own === null)
      throw new ClientError(
        "NO_ACCOUNT",
        "this needs a public account to send from; connect one and try again. Nothing was sent",
      );
    return own;
  }

  /** Who sends spends: the relayer when there is one, else the wallet's own account. */
  get spendsBy(): "wallet" | "relayer" {
    return this.#deps.submitter === undefined ? "wallet" : "relayer";
  }

  #tell(at: ClientProgress): void {
    this.#deps.progress?.(at);
  }

  /** An answer of the public account's own node. A contract's revert passes as it is. */
  async #ownAnswer<T>(answer: Promise<T>, what: string): Promise<T> {
    const ms = this.#deps.nodeTimeoutMs ?? OWN_NODE_TIMEOUT_MS;
    try {
      return await inTime(answer, ms, what);
    } catch (cause) {
      if (revertData(cause) !== null || lacksGas(cause)) throw cause;
      throw new ClientError(
        "CHAIN_STATE",
        `your account's node does not answer (${nodeReason(cause)}); check the connection and try again`,
        { request: what },
        cause,
      );
    }
  }

  /** Refuses to send while the wallet's own account sits on another network than the pool's. */
  async #requireOwnNetwork(own: OwnAccount): Promise<void> {
    const chainId = BigInt(
      (await this.#ownAnswer(
        own.node.send("eth_chainId", []),
        "the account's network",
      )) as string,
    );
    if (chainId !== this.#deps.config.chainId)
      throw new ClientError(
        "WRONG_NETWORK",
        `your account is on chain ${chainId}, and this pool is on chain ${this.#deps.config.chainId}; switch the account's network and try again. Nothing was sent`,
        {
          accountChainId: chainId.toString(),
          poolChainId: this.#deps.config.chainId.toString(),
        },
      );
  }

  #view<T>(
    name: string,
    args: unknown[],
    block: number | "latest",
  ): Promise<T> {
    return this.#nodes.ask(
      name,
      (node) =>
        new Contract(
          this.#deps.config.pool,
          DARK_POOL_INTERFACE,
          node,
        ).getFunction(name)(...args, { blockTag: block }) as Promise<T>,
    );
  }

  /** The chain head read straight from the node (a provider's cached block number can trail a receipt it just
   *  returned), waiting while it trails `floor`. */
  async #headAtLeast(floor: number): Promise<number> {
    for (let read = 0; read < HEAD_READS; read++) {
      const head = await this.#nodes.ask("the latest block", async (node) =>
        Number(BigInt((await node.send("eth_blockNumber", [])) as string)),
      );
      if (head >= floor) return head;
      if (read % TRAILING_READS === TRAILING_READS - 1)
        this.#nodes.leave(`it stands still below block ${floor}`);
      await pause(this.#deps.receiptPollMs);
    }
    throw new ClientError(
      "CHAIN_STATE",
      `the node's head stays below block ${floor}, where this session's last action landed; check the RPC serves one chain`,
      { block: floor.toString() },
    );
  }

  async #timeOf(block: number): Promise<bigint> {
    const time = await this.#nodes.ask("the block time", async (node) => {
      const b = (await node.send("eth_getBlockByNumber", [
        `0x${block.toString(16)}`,
        false,
      ])) as { timestamp?: unknown } | null;
      if (typeof b?.timestamp !== "string")
        throw new Error(`the node has no block ${block}`);
      return BigInt(b.timestamp);
    });
    return time;
  }

  #restore = (h: CheckedHistory): Promise<RestoredAccount> =>
    restoreAccount(this.#spending, h.history);

  /** Reads the history to the latest block, holds it to the chain and restores the wallet from the seed against it:
   *  from `source` when one is given, and from the pool's plain logs when it cannot serve. */
  async sync(
    source: ClientHistorySource | undefined = this.#deps.history,
    quiet = false,
  ): Promise<ClientState> {
    // A balance read beside a payment is no step of it.
    if (!quiet) this.#tell({ step: "reading" });
    const minBlock = this.#landedThrough;
    let servedReason: string | undefined;
    if (source !== undefined)
      try {
        const head = await this.#headAtLeast(minBlock);
        const trail = head - SOURCE_TRAIL_BLOCKS;
        // The exact block of the wallet's last transaction would name that transaction.
        const read = await this.#fromSource(
          source,
          minBlock > trail ? head : trail,
        );
        return await this.#stateAt(read.block, read.history, read.restored, {
          servedBy: "raven",
        });
      } catch (cause) {
        servedReason = shortReason(cause);
        this.#deps.log(`  reading plain logs instead: ${servedReason}`);
      }
    const { block, checked } = await this.#fromLogs(minBlock);
    return this.#stateAt(block, checked, await this.#restore(checked), {
      servedBy: "logs",
      ...(servedReason === undefined ? {} : { servedReason }),
    });
  }

  async #fromSource(
    source: ClientHistorySource,
    minBlock: number,
  ): Promise<{
    history: CheckedHistory;
    restored: RestoredAccount;
    block: number;
  }> {
    this.#reader.refresh();
    const built = new Map<CheckedHistory, number>();
    // What the wallet shows is its own restore, never one the source hands back.
    const own = new Map<CheckedHistory, RestoredAccount>();
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      const read = await Promise.race([
        source.read({
          minBlock,
          build: async (logs, toBlock) => {
            const checked = await this.#reader.build(logs, toBlock);
            built.set(checked, toBlock);
            return checked;
          },
          restore: async (history) => {
            const restored = await this.#restore(history);
            own.set(history, restored);
            return {
              heldApart: restored.heldApart.map(({ leafIndex, reason }) => ({
                leafIndex,
                reason,
              })),
            };
          },
        }),
        new Promise<never>((_, reject) => {
          timer = setTimeout(
            () => reject(new Error(`no answer within ${SOURCE_TIMEOUT_MS} ms`)),
            SOURCE_TIMEOUT_MS,
          );
        }),
      ]);
      if (built.get(read.history) !== read.block)
        throw new Error("it returned a history this wallet did not check");
      if (read.block < minBlock)
        throw new Error(
          `it stops at block ${read.block}, and the chain is past block ${minBlock}`,
        );
      return {
        history: read.history,
        block: read.block,
        restored: own.get(read.history) ?? (await this.#restore(read.history)),
      };
    } finally {
      clearTimeout(timer);
    }
  }

  async #takeRows(): Promise<void> {
    const { rows, log } = this.#deps;
    if (rows === undefined || this.#rowsTaken) return;
    this.#rowsTaken = true;
    try {
      await this.#logs.take(
        await inTime(rows(), ROWS_TIMEOUT_MS, "the file of older rows"),
      );
    } catch (cause) {
      log(`  the file of older rows is away (${shortReason(cause)})`);
    }
  }

  /** Plain logs: the stored rows and the tail first; after a mismatch everything again, from the other node if there
   *  is one. */
  async #fromLogs(
    minBlock: number,
  ): Promise<{ block: number; checked: CheckedHistory }> {
    const { config, logSpan, receiptPollMs } = this.#deps;
    await this.#takeRows();
    for (let read = 1; ; read++) {
      const block = await this.#headAtLeast(minBlock);
      const logs =
        read === 1
          ? this.#logs
          : new NodeLogs(this.#nodes, config, logSpan, null);
      this.#reader.refresh();
      logs.begin();
      try {
        const checked = await this.#reader.build(logs, block);
        // Stored rows only save time: a full disk costs the next session a longer read.
        await (read === 1 ? logs.keep(block) : this.#logs.forget()).catch(
          (cause: unknown) =>
            this.#deps.log(`  rows not stored: ${shortReason(cause)}`),
        );
        return { block, checked };
      } catch (cause) {
        if (
          !(cause instanceof ClientError) ||
          cause.code !== "NODE_INCOMPLETE" ||
          read >= HISTORY_READS
        )
          throw cause;
        this.#deps.log(`  ${cause.message}`);
        this.#nodes.leave("its log rows do not match the chain");
        await pause(receiptPollMs);
      }
    }
  }

  async #stateAt(
    block: number,
    { history, tree, saved }: CheckedHistory,
    restored: RestoredAccount,
    served: Pick<ClientState, "servedBy" | "servedReason">,
  ): Promise<ClientState> {
    const lostThroughLeaf = await this.#rows.lostThrough(restored.throughLeaf);
    this.#attempts ??= new PaymentAttemptLog(this.#rows.attempts, {
      lostThroughLeaf,
    });
    const [spendKeystore] = await this.#view<[string]>(
      "spendContext",
      [],
      block,
    );
    const keystoreTree = await keystoreTreeOf(history, spendKeystore);
    const reads = getAddress(spendKeystore);
    const base = baseKeystore(history);
    let failoverUntil: bigint | null = null;
    if (reads !== base) {
      const state = await this.#nodes.ask(
        "exitState",
        (node) =>
          new Contract(this.#deps.config.pool, POOL_EXIT_ABI, node).getFunction(
            "exitState",
          )({ blockTag: block }) as Promise<{ closureEndsAt: bigint }>,
      );
      failoverUntil = state.closureEndsAt;
    }
    return {
      block,
      history,
      tree,
      saved,
      restored,
      lostThroughLeaf,
      ...served,
      spendKeystore: reads,
      keystoreTree,
      baseKeystore: base,
      failoverUntil,
    };
  }

  /** The notes the wallet holds unspent at `state`, oldest first. */
  static unspent(state: ClientState): RestoredNote[] {
    return state.restored.notes.filter((n) => n.spentIn === null);
  }

  /** A new address for one payer, never one given out before, also across sessions of one store. */
  newAddress(): Promise<IssuedAddress> {
    const issued = this.#issuing.then(() => this.#issueNext());
    this.#issuing = issued.catch(() => undefined);
    return issued;
  }

  async #issueNext(): Promise<IssuedAddress> {
    const state = await this.sync(undefined, true);
    const used = state.restored.nextAddress;
    const given = await this.#rows.nextGiven();
    const d = given > used ? given : used > 0n ? used : 1n;
    let issued: IssuedAddress;
    try {
      issued = await this.#address(d, used === 0n ? null : used - 1n);
    } catch (cause) {
      if (!(cause instanceof ScanGapError)) throw cause;
      throw new ClientError(
        "ADDRESS_LIMIT",
        `${SCAN_GAP.address} addresses in a row wait for a payment, the most a wallet can find again from its phrase; use one already given out until one is paid`,
        { next: d.toString() },
        cause,
      );
    }
    await this.#rows.gaveOut(d);
    return issued;
  }

  #address(
    d: bigint,
    highestUsed: bigint | null,
    accountId?: bigint,
  ): Promise<IssuedAddress> {
    return issueAddress(
      this.#gen,
      this.#spending.recovery(this.#deps.config.pool),
      this.#deps.config.chainId,
      d,
      highestUsed,
      accountId === undefined ? undefined : { accountId },
    );
  }

  /** An address to gather notes at, one that shows no payment yet. The one a stopped call took is taken up again; when no
   *  new one may be given out, the wallet's own has to do. */
  async gatherAddress(state: ClientState): Promise<IssuedAddress> {
    const held = await this.#rows.gatheredAt();
    const used = state.restored.nextAddress;
    const paid = state.restored.notes.some(
      (n) => n.d === held && n.origin === "received",
    );
    if (held !== null && !paid)
      return this.#address(held, used === 0n ? null : used - 1n);
    try {
      const issued = await this.newAddress();
      await this.#rows.gatherAt(issued.d);
      return issued;
    } catch (cause) {
      if (cause instanceof ClientError && cause.code === "ADDRESS_LIMIT")
        return this.ownAddress();
      throw cause;
    }
  }

  /** The address the wallet's own shields go to, the same each time, so any two of its notes can be joined. */
  ownAddress(): Promise<IssuedAddress> {
    return this.#address(0n, null);
  }

  /** The wallet's next unused address, in its key form or in the form of a keystore account it holds. */
  async nextAddress(
    state: ClientState,
    accountId?: bigint,
  ): Promise<IssuedAddress> {
    const d = state.restored.nextAddress;
    return this.#address(d, d === 0n ? null : d - 1n, accountId);
  }

  /** The keystore accounts the wallet holds in the keystore the pool reads now. */
  static accountsInSpendKeystore(
    state: ClientState,
  ): RestoredKeystoreAccount[] {
    return state.restored.keystoreAccounts.filter(
      (a) => a.heldIn === state.spendKeystore,
    );
  }

  /** The keystore accounts held both in the keystore the pool reads now and in the base keystore: their notes stay
   *  spendable when a failover ends. Outside a failover, every account in the spend keystore. */
  static durableAccounts(state: ClientState): RestoredKeystoreAccount[] {
    const inBase = new Set(
      state.restored.keystoreAccounts
        .filter((a) => a.heldIn === state.baseKeystore)
        .map((a) => a.leaf.accountId),
    );
    return HowlClient.accountsInSpendKeystore(state).filter((a) =>
      inBase.has(a.leaf.accountId),
    );
  }

  /** Whether the pool's spends can take `note` now: a key-owned note always; an account note while the keystore the
   *  pool reads holds its account. */
  static spendableNow(state: ClientState, note: RestoredNote): boolean {
    if (note.holder.kind !== "account") return true;
    const id = note.holder.accountId;
    return HowlClient.accountsInSpendKeystore(state).some(
      (a) => a.leaf.accountId === id,
    );
  }

  #keystoreView(state: ClientState): KeystoreView {
    return {
      account: (accountId) => {
        const held = HowlClient.accountsInSpendKeystore(state).find(
          (a) => a.leaf.accountId === accountId,
        );
        if (held === undefined)
          throw new ClientError(
            "NOTE_SELECTION",
            `keystore account 0x${accountId.toString(16)} is not in keystore ${state.spendKeystore}, which the pool's spends read now; its notes spend once the pool reads a keystore holding it`,
            { accountId: accountId.toString(), keystore: state.spendKeystore },
          );
        return {
          registeredAt: held.keystore,
          n: held.n,
          slot: held.slot,
          leaf: held.leaf,
          path: state.keystoreTree.path(held.slot),
        };
      },
    };
  }

  /** The words a spend of the notes at `inputs` proves against: the pool's last saved root, when it already covers
   *  them. Notes that arrived after it, anyone's, change nothing. Saves a root first when one of the notes is newer. */
  async #chainView(
    state: ClientState,
    inputs: readonly bigint[],
  ): Promise<SpendChainView> {
    const { leafCount } = state.saved;
    const root = toBeHex(state.saved.root, 32);
    if (inputs.some((leaf) => leaf >= BigInt(leafCount))) {
      this.#deps.log("  saving a root over the newest notes");
      this.#tell({ step: "saving-root" });
      await this.#checkpoint(state);
      throw new ClientError(
        "RACE",
        "the note was newer than the pool's last saved root, and a new root is saved now",
        { leafCount: leafCount.toString(), [ROOT_SAVED]: "yes" },
      );
    }
    const [savedAt] = await this.#view<[bigint]>("rootStamp", [root], "latest");
    const ksRoot = await this.#reader.keystoreRoot(
      state.spendKeystore,
      state.block,
    );
    if (ksRoot !== state.keystoreTree.root())
      throw new ClientError(
        "RACE",
        `keystore ${state.spendKeystore} moved since block ${state.block} (root 0x${ksRoot.toString(16)})`,
        { keystore: state.spendKeystore },
      );
    const [, hookRoot] = await this.#view<[string, bigint]>(
      "spendContext",
      [],
      "latest",
    );
    const ring = ComplianceKeyRing.from(state.history.complianceKeys);
    const paths = new Map<bigint, readonly bigint[]>();
    for (const leaf of inputs)
      paths.set(
        leaf,
        (await state.tree.getMerklePathAt(Number(leaf), leafCount)).map((f) =>
          f.toBigInt(),
        ),
      );
    return {
      root: state.saved.root,
      rootTime: savedAt,
      keystore: { root: ksRoot, currentAt: await this.#timeOf(state.block) },
      hookRoot,
      compliance: ring.current().key,
      ring,
      path: (i) => {
        const path = paths.get(i);
        if (path === undefined)
          throw new ClientError(
            "NOTE_SELECTION",
            `no path was built for leaf ${i}`,
            { leafIndex: i.toString() },
          );
        return path;
      },
    };
  }

  /** Has the pool save a root over every note so far, and waits until one covers them all: waiting for the wallet's own
   *  note alone would show the node which one it is. */
  async #checkpoint(state: ClientState): Promise<void> {
    const call = {
      to: this.#deps.config.pool,
      data: DARK_POOL_INTERFACE.encodeFunctionData("checkpoint"),
    };
    const { submitter } = this.#deps;
    if (submitter === undefined) {
      await this.#send(call.to, call.data, "checkpoint");
      return;
    }
    const outcome = await this.#answered(
      submitter.submit(call, {
        planId: "checkpoint",
        nullifiers: [],
        commitments: [],
      }),
    );
    const deadline = Date.now() + this.#deps.receiptTimeoutMs;
    for (;;) {
      const [, leafCount] = await this.#view<[string, bigint, bigint]>(
        "latestCheckpoint",
        [],
        "latest",
      );
      if (leafCount >= BigInt(state.tree.nextLeafIndex)) break;
      if (outcome.status === "not-sent" || outcome.status === "reverted")
        throw new ClientError(
          "SUBMISSION",
          `checkpoint: the relayer did not land it (${outcomeText(outcome)})`,
          { statement: "checkpoint", status: outcome.status },
        );
      if (Date.now() >= deadline)
        throw new ClientError(
          "SUBMISSION",
          `checkpoint: no saved root covers the note yet; try again in a minute`,
          { statement: "checkpoint", status: outcome.status },
        );
      await pause(this.#deps.receiptPollMs);
    }
    await this.#sawBlock(await this.#headAtLeast(0));
  }

  /** Sends a transaction from the wallet's own account over that account's own node, and waits for its receipt. */
  async #send(
    to: string,
    data: string,
    what: string,
  ): Promise<SentTransaction> {
    const own = this.#own();
    await this.#requireOwnNetwork(own);
    let gasLimit: bigint;
    try {
      const estimate = await this.#ownAnswer(
        own.node.estimateGas({ from: own.from, to, data }),
        "the gas estimate",
      );
      gasLimit = (estimate * (100n + GAS_MARGIN_PERCENT)) / 100n;
      if (what === "checkpoint") gasLimit += NEW_STORAGE_GAS;
    } catch (cause) {
      if (lacksGas(cause)) throw noGas(what, cause);
      throw new ClientError(
        "SUBMISSION",
        `${what}: the node's gas estimate reverts, so nothing was sent (${nodeReason(cause)})`,
        { step: what, to },
        cause,
      );
    }
    let txHash: string | null = null;
    try {
      txHash = await this.#before(
        sendFrom(own.signer, {
          to,
          data,
          gasLimit,
          chainId: this.#deps.config.chainId,
        }),
      );
      const receipt = await this.#included(own, txHash);
      if (receipt === null)
        throw Object.assign(new Error("no receipt in time"), {
          code: "TIMEOUT",
        });
      if (receipt.status !== 1)
        throw new Error(`receipt status ${String(receipt.status)}`);
      await this.#sawBlock(receipt.blockNumber);
      return {
        txHash,
        blockNumber: receipt.blockNumber,
        gasUsed: receipt.gasUsed,
      };
    } catch (cause) {
      if (txHash === null && isDeclined(cause))
        throw new ClientError(
          "DECLINED",
          `${what}: your account did not send it (${nodeReason(cause)}), and nothing was sent`,
          { step: what },
          cause,
        );
      if (txHash === null && lacksGas(cause)) throw noGas(what, cause);
      const late = (cause as { code?: unknown }).code === "TIMEOUT";
      throw new ClientError(
        "SUBMISSION",
        txHash === null
          ? `${what}: the transaction failed before the node returned its hash (${nodeReason(cause)})`
          : late
            ? `${what}: transaction ${txHash} is not in a block yet; wait for it, then try again`
            : `${what}: transaction ${txHash} reverted on chain, and its gas is spent (${nodeReason(cause)})`,
        { step: what, ...(txHash === null ? {} : { txHash }) },
        cause,
      );
    }
  }

  /** The action handed to the chain whose result this wallet has not seen, or null. */
  async pending(): Promise<OpenAction | null> {
    const last = await this.settle();
    if (last === null) return null;
    if (last.now === "open") return last.action;
    await this.told();
    return null;
  }

  /** The action in flight as its row says, without reading the chain. */
  openAction(): Promise<OpenAction | null> {
    return this.#rows.openAction();
  }

  /** Every action that may still land, or landed a short while ago, without reading the chain. */
  actions(): Promise<OpenAction[]> {
    return this.#rows.actions();
  }

  /** The results not told yet, oldest first, without reading the chain. */
  async news(): Promise<News[]> {
    return (await this.#rows.news()).filter(
      ({ action: { call } }) =>
        !this.#heard.has(call.data) && call.data !== this.#inHand,
    );
  }

  /** Marks `news`, or all of it, as told in this session. It is forgotten a moment later, or with the next action. */
  async told(news?: readonly News[]): Promise<void> {
    for (const n of news ?? (await this.#rows.news()))
      this.#heard.set(n.action.call.data, n);
    clearTimeout(this.#hearing);
    this.#hearing = setTimeout(() => void this.#forgetHeard(), HEARD_MS);
    (this.#hearing as { unref?: () => void }).unref?.();
  }

  /** Lets go of the results the user has heard. Not at once: a page that reloads between the result and its display
   *  would never show it, and the user would ask again. */
  async #forgetHeard(): Promise<void> {
    const heard = [...this.#heard.values()];
    if (heard.length === 0) return;
    try {
      await this.#rows.told(heard);
      for (const n of heard) this.#heard.delete(n.action.call.data);
    } catch (cause) {
      this.#deps.log(`  results stay stored: ${shortReason(cause)}`);
    }
  }

  /** Looks up what became of the actions sent: the oldest result not told yet, else the action still open, else null. A
   *  result stays until `told`. */
  async settle(quiet = false): Promise<SettledAction | null> {
    if ((await this.#rows.actions()).length > 0)
      await this.#review(await this.sync(undefined, quiet));
    const [news] = await this.news();
    if (news !== undefined)
      return news.landing === null
        ? { now: "expired", action: news.action }
        : { now: "landed", action: news.action, landing: news.landing };
    const action =
      (await this.#rows.openAction()) ??
      (await this.#rows.actions()).find(
        (a) => a.call.data === this.#inHand && a.state === "landed",
      );
    return action === undefined ? null : { now: "open", action };
  }

  /** Holds every action sent against the chain at `state`. */
  async #review(state: ClientState): Promise<void> {
    const actions = await this.#rows.actions();
    if (actions.length === 0) return;
    const chainTime = await this.#timeOf(state.block);
    const spent = new Set(state.history.actions.flatMap((a) => a.nullifiers));
    const minted = state.history.actions.map(
      (a) => new Set(a.outputs.map((o) => o.leaf)),
    );
    for (const a of actions) {
      const shows = minted.some((leaves) =>
        a.leaves.every((l) => leaves.has(l)),
      );
      if (a.state === "landed") {
        if (!shows) {
          this.#deps.log(
            `  the chain dropped the block the ${a.action} was in; it may land again`,
          );
          this.#heard.delete(a.call.data);
          await this.#rows.reopen(a);
        } else if (state.block > (a.landedAt ?? 0) + REORG_BLOCKS)
          await this.#rows.drop(a);
        continue;
      }
      const landing = shows ? await this.#findInLog(a, state.block) : null;
      if (shows && landing !== "another") {
        await this.#rows.settle(
          a,
          landing ?? {
            txHash: a.txHash,
            blockNumber: state.block,
            payout: a.recipient === null ? null : "unknown",
          },
        );
        this.#deps.log(`  the ${a.action} sent earlier landed`);
        continue;
      }
      const beaten = a.nullifiers.some((n) => spent.has(n));
      if (!beaten && !this.#expired(a, state.block, chainTime)) continue;
      // Another read may have settled it, and a new deposit may hold its counter by now.
      if (await this.#rows.settle(a, null)) await this.#rows.free(a.reserved);
      this.#deps.log(
        `  the ${a.action} sent earlier ${beaten ? "lost its note to another one" : "expired"} and can no longer land`,
      );
    }
  }

  /** Whether the pool refuses `a` for its age. One node's clock is not enough to give it up: the device's has to agree,
   *  or enough blocks to have passed. */
  #expired(a: OpenAction, block: number, chainTime: bigint): boolean {
    return (
      chainTime > a.expiry + EXPIRY_MARGIN_S &&
      (this.#now() > a.expiry || block > a.fromBlock + ACTION_LIFETIME_BLOCKS)
    );
  }

  /** `work`, or a failure once an action has lived its time: an account that never answers holds the wallet no longer
   *  than that. Counted from now, since the device's clock may be off. */
  #before<T>(work: Promise<T>): Promise<T> {
    const start = this.#now();
    let settled = false;
    const done = work.finally(() => {
      settled = true;
    });
    const late = async (): Promise<never> => {
      while (
        !settled &&
        this.#now() - start <= ACTION_LIFETIME_S + EXPIRY_GRID_S
      )
        await pause(this.#deps.receiptPollMs);
      throw new Error("your account gave no answer in time");
    };
    return Promise.race([done, late()]);
  }

  /** A relayer's answer, or `unknown` when it gives none in time. */
  async #answered(
    answer: Promise<SubmissionOutcome>,
  ): Promise<SubmissionOutcome> {
    const { receiptTimeoutMs } = this.#deps;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const late = new Promise<SubmissionOutcome>((resolve) => {
      timer = setTimeout(
        () =>
          resolve({
            status: "unknown",
            detail: `no answer from the relayer within ${receiptTimeoutMs} ms`,
            resumeToken: null,
          }),
        receiptTimeoutMs,
      );
    });
    try {
      return await Promise.race([answer, late]);
    } finally {
      clearTimeout(timer);
    }
  }

  /** Runs one action at a time: refuses while another one of this session runs, or while one sent earlier may still
   *  land, so no try is ever paid beside its retry. */
  async #act<T>(
    what: string,
    sentBy: "wallet" | "relayer",
    action: (state: ClientState) => Promise<T>,
  ): Promise<T> {
    if (this.#running !== null)
      throw new ClientError(
        "ACTION_OPEN",
        `${what}: a ${this.#running} is running; wait for it to finish`,
        { running: this.#running },
      );
    this.#acting = this.#next;
    this.#running = what;
    try {
      // Whoever asks for more has heard what came before.
      await this.#forgetHeard();
      if (sentBy === "wallet") await this.#requireOwnNetwork(this.#own());
      return await this.#retrying(what, async () => {
        const state = await this.sync();
        await this.#review(state);
        const open = await this.#rows.openAction();
        if (open !== null) throw stillOpen(what, open);
        await this.#refuseRepeat(what);
        return action(state);
      });
    } finally {
      this.#running = null;
    }
  }

  /** Refuses `what` while the user has not heard that an earlier one landed: this one may be its repeat. */
  async #refuseRepeat(what: string): Promise<void> {
    const landed = (await this.news()).find(
      (n) =>
        n.landing !== null && !n.action.internal && n.action.action === what,
    );
    if (landed !== undefined)
      throw new ClientError(
        "EARLIER_LANDED",
        `the ${what} sent earlier has landed, and nothing new was sent`,
        landed.landing?.txHash ? { txHash: landed.landing.txHash } : {},
      );
  }

  /** When an action built at `state` expires: 30 minutes on, on a grid, by the device's clock while it is near the chain's. */
  async #expiryAt(state: ClientState): Promise<bigint> {
    const [chain, here] = [await this.#timeOf(state.block), this.#now()];
    const drift = chain > here ? chain - here : here - chain;
    if (drift > CLOCK_DRIFT_S)
      this.#deps.log(
        `  this device's clock and the chain's are ${drift} s apart; using the chain's`,
      );
    const end = (drift > CLOCK_DRIFT_S ? chain : here) + ACTION_LIFETIME_S;
    return end + ((EXPIRY_GRID_S - (end % EXPIRY_GRID_S)) % EXPIRY_GRID_S);
  }

  /** What an action is bound to: this pool, 30 minutes, and the wallet's own account unless a relayer sends it. */
  async #binding(state: ClientState, relayed: boolean): Promise<PoolBinding> {
    return {
      chainId: this.#deps.config.chainId,
      pool: this.#deps.config.pool,
      submitter: relayed ? ZeroAddress : this.#own().from,
      expiry: await this.#expiryAt(state),
    };
  }

  #spendBinding(state: ClientState): Promise<PoolBinding> {
    return this.#binding(state, this.#deps.submitter !== undefined);
  }

  /** Runs `action` again on a fresh sync when another user's transaction moved the state it was built on. */
  async #retrying<T>(what: string, action: () => Promise<T>): Promise<T> {
    let saves = 0;
    for (let attempt = 1; ; attempt++) {
      try {
        return await action();
      } catch (err) {
        if (!(err instanceof ClientError) || err.code !== "RACE") throw err;
        // The wallet's own step, not a lost race: it costs no attempt.
        if (ROOT_SAVED in err.context && saves++ < RACE_ATTEMPTS) {
          attempt--;
          continue;
        }
        if (attempt >= RACE_ATTEMPTS)
          throw new ClientError(
            "RACE",
            `${what}: other transactions moved the pool's state ${attempt} times in a row; run it again later (${err.message})`,
            { ...err.context, attempts: attempt.toString() },
            err,
          );
        await pause(this.#deps.receiptPollMs);
        this.#deps.log(
          `  ${what}: ${err.message}; building it again (attempt ${attempt + 1} of ${RACE_ATTEMPTS})`,
        );
      }
    }
  }

  async #prove<A extends PoolStatement>(
    action: A,
    witness: Parameters<ClientProver[A]>[0],
  ): Promise<ProvedStatement> {
    this.#tell({ step: "proving", action });
    const prove = this.#deps.prover[action] as (
      w: Parameters<ClientProver[A]>[0],
    ) => Promise<ProvedStatement>;
    try {
      return await prove.call(this.#deps.prover, witness);
    } catch (cause) {
      throw new ClientError(
        "PROVER",
        `the proof was not made, and no ${action} was sent (${nodeReason(cause)}); try again`,
        { statement: action },
        cause,
      );
    }
  }

  async #land(
    state: ClientState,
    statement: PoolStatement,
    proof: ProvedStatement,
    context: BoundContextWords,
    about: {
      readonly minted: readonly MintedForWallet[];
      readonly nullifiers?: readonly bigint[];
      readonly spends?: readonly bigint[];
      readonly recipient?: string;
      readonly reserved?: DepositReservation;
      readonly internal?: boolean;
      readonly takenOnce?: boolean;
    },
  ): Promise<LandedAction> {
    const ctx = {
      submitter: context.submitter,
      expiry: context.expiry,
      record: [context.record[0], context.record[1]] as const,
    };
    const prepared = preparePoolCall(
      this.#deps.config.pool,
      statement === "withdraw"
        ? {
            statement,
            proof: hexlify(proof.proof),
            publicInputs: proof.publicInputs,
            context: ctx,
            intentHash: ZeroHash,
          }
        : {
            statement,
            proof: hexlify(proof.proof),
            publicInputs: proof.publicInputs,
            context: ctx,
          },
    );
    const { minted, nullifiers = [], reserved } = about;
    const open: OpenAction = {
      action: statement,
      call: prepared.call,
      leaves: prepared.commitments.map((c) => c.toBigInt()),
      nullifiers,
      spends: about.spends ?? [],
      recipient:
        about.recipient === undefined ? null : getAddress(about.recipient),
      reserved:
        reserved === undefined
          ? null
          : { lane: reserved.lane, counter: reserved.counter },
      expiry: context.expiry,
      txHash: null,
      relayed: context.submitter === ZeroAddress,
      fromBlock: state.block + 1,
      internal: about.internal ?? false,
      takenOnce: about.takenOnce ?? false,
      state: "open",
      landedAt: null,
    };
    const relayer = open.relayed ? this.#deps.submitter : undefined;
    try {
      if (relayer === undefined) await this.#requireOwnNetwork(this.#own());
      await this.#rows.save(open);
    } catch (cause) {
      await this.#rows.free(open.reserved);
      throw cause;
    }
    const landed = await this.#handOver(open, relayer, {
      planId: `${statement}-${Date.now()}`,
      nullifiers: nullifiers.map((n) => new Fr(n)),
      commitments: prepared.commitments,
    });
    return { action: statement, ...landed, nullifiers, minted };
  }

  /** Sends an open action and sees it land: by its receipt from the wallet's own account, and by the pool's log when a
   *  relayer sent it. It stops being open only once it landed or nobody can land it any more; `again` marks a call someone
   *  else may already hold, so a refusal now does not end it. */
  async #handOver(
    open: OpenAction,
    relayer: SubmitterPort | undefined,
    context: Parameters<SubmitterPort["submit"]>[1],
    again = false,
  ): Promise<Handed> {
    this.#inHand = open.call.data;
    try {
      return await this.#handToChain(open, relayer, context, again);
    } finally {
      this.#inHand = null;
    }
  }

  async #handToChain(
    open: OpenAction,
    relayer: SubmitterPort | undefined,
    context: Parameters<SubmitterPort["submit"]>[1],
    again: boolean,
  ): Promise<Handed> {
    const { action } = open;
    this.#sending = action;
    this.#tell({
      step: "sending",
      action,
      by: relayer === undefined ? "wallet" : "relayer",
    });
    let outcome: SubmissionOutcome;
    try {
      outcome =
        relayer === undefined
          ? await this.#before(this.#own().direct.submit(open.call, context))
          : await this.#answered(relayer.submit(open.call, context));
    } catch (cause) {
      outcome = {
        status: "unknown",
        detail: nodeReason(cause),
        resumeToken: null,
      };
    }
    if (
      outcome.status === "not-sent" ||
      (outcome.status === "reverted" && !open.relayed)
    )
      return this.#refused(open, outcome, relayer !== undefined, again);
    const txHash =
      "txHash" in outcome
        ? outcome.txHash
        : outcome.status === "unknown"
          ? outcome.resumeToken
          : null;
    if (txHash !== null) await this.#rows.update(open, { txHash });
    if (relayer !== undefined) this.#tell({ step: "confirming", action });
    let seen: Landing | null;
    let gasUsed: bigint | null = null;
    if (relayer === undefined && outcome.status === "included") {
      const receipt = await this.#receipt(outcome.txHash);
      gasUsed = receipt?.gasUsed ?? null;
      const { pool } = this.#deps.config;
      const read =
        receipt === null
          ? null
          : landingIn(receipt.logs, open, pool, await this.limits.exitQueue());
      // A transaction that went through is not yet this action: a smart account's can carry its failure.
      seen =
        read !== null && read !== "another"
          ? read
          : receipt === null
            ? await this.#seenInLog(open)
            : await this.#look(open);
    } else
      seen =
        relayer === undefined || outcome.status === "reverted"
          ? await this.#look(open)
          : await this.#seenInLog(open);
    if (seen !== null) {
      await this.#landed(open, seen);
      return { ...seen, txHash: seen.txHash ?? "", gasUsed };
    }
    throw new ClientError(
      "UNCONFIRMED",
      `${action}: it was sent and has not shown on chain yet (${outcomeText(outcome)}). It lands by ${isoTime(open.expiry)} or not at all; the wallet starts nothing new until then`,
      {
        statement: action,
        status: outcome.status,
        expiry: open.expiry.toString(),
        ...(txHash === null ? {} : { txHash }),
      },
    );
  }

  /** An action the account or the relayer says was not sent, or that reverted from the wallet's own account. */
  async #refused(
    open: OpenAction,
    outcome: SubmissionOutcome,
    byRelayer: boolean,
    again: boolean,
  ): Promise<Handed> {
    const { action } = open;
    const errorName: Readonly<Record<string, string>> =
      "errorName" in outcome && outcome.errorName !== undefined
        ? { errorName: outcome.errorName }
        : {};
    if (errorName.errorName === "NullifierAlreadySpent")
      return this.#spentBefore(open);
    if (!again) {
      if (byRelayer) await this.#rows.update(open, { state: "refused" });
      else {
        await this.#rows.drop(open);
        await this.#rows.free(open.reserved);
      }
      if (!byRelayer && trailsBehind(outcome))
        throw new ClientError(
          "RACE",
          `your account's node had not caught up with the pool (${outcomeText(outcome)})`,
          { statement: action },
        );
    }
    if (
      !byRelayer &&
      outcome.status === "not-sent" &&
      /insufficient funds/i.test(outcome.detail)
    )
      throw noGas(action);
    if (!byRelayer && outcome.status === "not-sent" && outcome.stage === "send")
      throw new ClientError(
        "DECLINED",
        `${action}: your account did not send it (${outcome.detail}), and nothing was sent`,
        { statement: action },
      );
    throw new ClientError("SUBMISSION", `${action}: ${outcomeText(outcome)}`, {
      statement: action,
      status: outcome.status,
      ...errorName,
    });
  }

  /** The pool says a note of `open` is spent. By what decides: by this very call, then it landed; by another one, then the
   *  caller picks its notes again; and until that shows, nothing else may pay in its place. */
  async #spentBefore(open: OpenAction): Promise<Handed> {
    const { action } = open;
    await this.#rows.update(open, { state: "refused" });
    this.#nodes.leave("it did not show that a note is spent");
    const deadline = Date.now() + this.#deps.receiptTimeoutMs;
    for (;;) {
      await this.#logs.forget();
      const state = await this.sync(undefined, true);
      await this.#review(state);
      const own = (await this.#rows.news()).find(
        (n) => n.action.call.data === open.call.data,
      );
      if (own?.landing) {
        await this.told([own]);
        const { landing } = own;
        return { ...landing, txHash: landing.txHash ?? "", gasUsed: null };
      }
      const spent = state.history.actions.some((a) =>
        a.nullifiers.some((n) => open.nullifiers.includes(n)),
      );
      if (spent)
        throw new ClientError(
          "CHAIN_STATE",
          "another transaction of this wallet spent that note first, and nothing new was sent",
          { statement: action, [NOTE_SPENT]: "yes" },
        );
      if (Date.now() >= deadline) break;
      await pause(this.#deps.receiptPollMs);
    }
    await this.#rows.update(open, { state: "open" });
    throw new ClientError(
      "UNCONFIRMED",
      `${action}: the pool says its note is spent, and no node shows by what yet; the wallet starts nothing new until it shows, or until ${isoTime(open.expiry)}`,
      { statement: action, expiry: open.expiry.toString() },
    );
  }

  async #landed(open: OpenAction, landing: Landing): Promise<void> {
    await this.#sawBlock(landing.blockNumber);
    await this.#rows.settle(open, landing);
    await this.told([{ action: open, landing }]);
  }

  /** Later reads, also of a later session, go at least to `block`. */
  async #sawBlock(block: number): Promise<void> {
    this.#landedThrough = Math.max(this.#landedThrough, block);
    await this.#rows.landedIn(block);
  }

  async #receipt(txHash: string): Promise<TransactionReceipt | null> {
    try {
      return await this.#ownAnswer(
        this.#own().node.getTransactionReceipt(txHash),
        "the receipt",
      );
    } catch {
      return null;
    }
  }

  /** The receipt of `txHash` once it is in a block, or null when it is in none in time. A missed answer is asked again. */
  async #included(
    own: OwnAccount,
    txHash: string,
  ): Promise<TransactionReceipt | null> {
    const deadline = Date.now() + this.#deps.receiptTimeoutMs;
    for (;;) {
      const receipt = await this.#ownAnswer(
        own.node.getTransactionReceipt(txHash),
        "the receipt",
      ).catch(() => null);
      if (receipt !== null || Date.now() >= deadline) return receipt;
      await pause(this.#deps.receiptPollMs);
    }
  }

  /** One look for `open` in the pool's own log. */
  async #look(open: OpenAction): Promise<Landing | null> {
    try {
      const seen = await this.#findInLog(open, await this.#headAtLeast(0));
      return seen === "another" ? null : seen;
    } catch {
      return null;
    }
  }

  /** Waits for `open` to show in the pool's own log; null when it does not in time. */
  async #seenInLog(open: OpenAction): Promise<Landing | null> {
    const deadline = Date.now() + this.#deps.receiptTimeoutMs;
    for (;;) {
      let seen: ReturnType<typeof landingIn> = null;
      try {
        seen = await this.#findInLog(open, await this.#headAtLeast(0));
      } catch (cause) {
        // It was sent: a node that is away now does not change that.
        this.#deps.log(`  ${shortReason(cause)}`);
      }
      if (seen !== null && seen !== "another") {
        void this.#lookOn(open);
        return seen;
      }
      if (seen === "another" || Date.now() >= deadline) return null;
      await pause(this.#deps.receiptPollMs);
    }
  }

  /** Looks a few more times: the last look must not mark the block the action landed in. */
  async #lookOn(open: OpenAction): Promise<void> {
    try {
      for (let i = 0; i < LOOKS_AFTER; i++) {
        await pause(this.#deps.receiptPollMs);
        await this.#findInLog(open, await this.#headAtLeast(0));
      }
    } catch {
      // The action has landed: nothing depends on these reads.
    }
  }

  /** Where `open` landed up to `toBlock`, looked up in every row of the pool and its payout queue from a round block on, and
   *  never asked for by name. */
  async #findInLog(
    open: OpenAction,
    toBlock: number,
  ): Promise<ReturnType<typeof landingIn>> {
    const { pool, startBlock } = this.#deps.config;
    const queue = await this.limits.exitQueue();
    const from =
      Math.floor((open.fromBlock - REORG_BLOCKS) / REORG_BLOCKS) * REORG_BLOCKS;
    const rows = await this.#logs.placed({
      address: queue === ZeroAddress ? [pool] : [pool, queue],
      fromBlock: Math.max(startBlock, from),
      toBlock,
    });
    return landingIn(rows, open, pool, queue);
  }

  /** Sends the action in flight again, word for word, from the wallet's own account: the way out when the relayer is
   *  down. The pool takes a spend once at most, whoever lands it; it would take a deposit twice, so that one waits. */
  async sendOpenAction(): Promise<LandedAction> {
    if (this.#running !== null)
      throw new ClientError(
        "ACTION_OPEN",
        `a ${this.#running} is running; wait for it to finish`,
        { running: this.#running },
      );
    this.#acting = this.#next;
    this.#running = "resend";
    try {
      await this.#review(await this.sync());
      const open = await this.#rows.openAction();
      if (open === null)
        throw new ClientError(
          "CHAIN_STATE",
          "no action is waiting: the last one landed or expired",
        );
      if (!open.relayed) this.#requireSameAccount(open);
      if (open.action === "deposit" && !open.takenOnce)
        throw new ClientError(
          "ACTION_OPEN",
          `your account's approval would let the pool take this deposit twice, so it is not sent again; speed it up or cancel it in your account, or wait until ${isoTime(open.expiry)}, when the pool stops accepting it`,
          { action: open.action, expiry: open.expiry.toString() },
        );
      await this.#requireOwnNetwork(this.#own());
      const landed = await this.#handOver(
        open,
        undefined,
        {
          planId: `${open.action}-again`,
          nullifiers: [],
          commitments: open.leaves.map((l) => new Fr(l)),
        },
        true,
      );
      return { action: open.action, ...landed, nullifiers: [], minted: [] };
    } finally {
      this.#running = null;
    }
  }

  /** Refuses to send `open` from another account than the one its proof names: the pool would refuse it too. */
  #requireSameAccount(open: OpenAction): void {
    const context = DARK_POOL_INTERFACE.parseTransaction({
      data: open.call.data,
    })?.args[2] as { readonly submitter: string } | undefined;
    const { from } = this.#own();
    if (context !== undefined && context.submitter !== from)
      throw new ClientError(
        "NO_ACCOUNT",
        `this was made for account ${context.submitter}, and only that one can send it; connect it and try again`,
        { needed: context.submitter, connected: from },
      );
  }

  #note(state: ClientState, leafIndex: bigint): RestoredNote {
    const note = HowlClient.unspent(state).find(
      (n) => n.leafIndex === leafIndex,
    );
    if (note === undefined)
      throw new ClientError(
        "NOTE_SELECTION",
        `no unspent note of this wallet at leaf ${leafIndex}`,
        { leafIndex: leafIndex.toString() },
      );
    return note;
  }

  /** Approves exactly `value` of `token` to the pool when the allowance is short, then deposits it to `to` (the
   *  wallet's own address when omitted) on this store's deposit lane. Always from the wallet's own account, and bound
   *  to it: nobody else can send the proof, and after 30 minutes nobody can. */
  async deposit(
    token: string,
    value: bigint,
    to?: IssuedAddress,
  ): Promise<LandedAction> {
    return this.#act("deposit", "wallet", async (state) => {
      const recipient = to ?? (await this.ownAddress());
      const account = recipient.account;
      if (
        account !== null &&
        !HowlClient.durableAccounts(state).some(
          (a) => a.leaf.accountId === account.accountId,
        )
      )
        throw new ClientError(
          "NOTE_SELECTION",
          `keystore account 0x${account.accountId.toString(16)} is not held in both the keystore the pool reads now (${state.spendKeystore}) and the pool's own keystore (${state.baseKeystore}); a deposit to it could stay unspendable once a failover ends`,
          {
            accountId: account.accountId.toString(),
            spendKeystore: state.spendKeystore,
            baseKeystore: state.baseKeystore,
          },
        );
      const own = this.#own();
      await this.#requireOwnNetwork(own);
      const erc20 = new Contract(getAddress(token), ERC20_ABI, own.node);
      const allowance = (await erc20.getFunction("allowance")(
        own.from,
        this.#deps.config.pool,
      )) as bigint;
      const approves = allowance < value;
      if (approves) {
        this.#tell({ step: "approving" });
        await this.#send(
          getAddress(token),
          erc20.interface.encodeFunctionData("approve", [
            this.#deps.config.pool,
            value,
          ]),
          "approve",
        );
      }
      const lanes = state.restored.depositLanes;
      const lane = DepositLane.open(
        this.#rows.counters,
        await this.#rows.depositLane(() => laneAfterSeedRestore(lanes)),
        lanes.length === 0
          ? null
          : lanes.reduce((h, l) => (l.lane > h ? l.lane : h), 0n),
      );
      await lane.resume(lanes.find((l) => l.lane === lane.lane));
      const reservation = await lane.reserve();
      const ring = ComplianceKeyRing.from(state.history.complianceKeys);
      const asset = assetId(
        BigInt(getAddress(token)),
        this.#deps.config.chainId,
      );
      let a: Awaited<ReturnType<typeof assembleDeposit>>;
      let proof: ProvedStatement;
      try {
        a = await assembleDeposit({
          spending: this.#spending,
          at: await this.#binding(state, false),
          compliance: ring.current().key,
          to: recipient,
          keystore: this.#keystoreView(state),
          reservation,
          assetId: asset,
          value,
        });
        proof = await this.#prove("deposit", a.witness);
      } catch (cause) {
        // Nobody has seen it, so the next deposit can take its counter.
        await this.#rows.free(reservation);
        throw cause;
      }
      let landed: LandedAction;
      try {
        landed = await this.#land(state, "deposit", proof, a.context, {
          minted: [{ leaf: a.output.output.leaf, value, assetId: asset }],
          reserved: reservation,
          takenOnce: approves || allowance < 2n * value,
        });
      } catch (cause) {
        if (
          approves &&
          cause instanceof ClientError &&
          UNAPPROVED.has(cause.context.errorName)
        )
          throw new ClientError(
            "RACE",
            "your account's node does not show the approval yet",
            { token },
            cause,
          );
        throw cause;
      }
      // It landed whatever the store says; the next sync finds it on chain.
      await lane
        .landed(reservation)
        .catch((cause: unknown) =>
          this.#deps.log(`  deposit counter not stored: ${shortReason(cause)}`),
        );
      return landed;
    });
  }

  /** Pays `value` from the note at `leafIndex` to `payee`; the change stays with the wallet. */
  async transfer(
    leafIndex: bigint,
    payee: PaymentAddress,
    value: bigint,
    memo: [bigint, bigint],
    /** Set for a payment to the wallet itself, which moves a note and pays nobody. */
    internal = false,
  ): Promise<LandedAction & { readonly payment: MintedForWallet }> {
    return this.#act(
      internal ? "gather" : "transfer",
      this.spendsBy,
      async (state) => {
        const input = this.#note(state, leafIndex);
        const attempts = this.#attempts;
        if (attempts === null)
          throw new ClientError(
            "CHAIN_STATE",
            "no restore opened this session",
          );
        const a = await assembleTransfer({
          spending: this.#spending,
          at: await this.#spendBinding(state),
          view: await this.#chainView(state, [leafIndex]),
          keystore: this.#keystoreView(state),
          input,
          payee,
          value,
          memo,
          attempts,
        });
        const asset = input.note.assetId;
        const payment = { leaf: a.payment.leaf, value, assetId: asset };
        const landed = await this.#land(
          state,
          "transfer",
          await this.#prove("transfer", a.witness),
          a.context,
          {
            minted: [
              {
                leaf: a.change.output.leaf,
                value: input.note.value - value,
                assetId: asset,
              },
            ],
            nullifiers: a.nullifiers,
            spends: [leafIndex],
            internal,
          },
        );
        return { ...landed, payment };
      },
    );
  }

  /** Splits the note at `leafIndex` into `first` and the rest, both the wallet's. */
  async split(leafIndex: bigint, first: bigint): Promise<LandedAction> {
    return this.#act("split", this.spendsBy, async (state) => {
      const input = this.#note(state, leafIndex);
      const a = await assembleSplit({
        spending: this.#spending,
        at: await this.#spendBinding(state),
        view: await this.#chainView(state, [leafIndex]),
        keystore: this.#keystoreView(state),
        input,
        first,
      });
      const asset = input.note.assetId;
      return this.#land(
        state,
        "split",
        await this.#prove("split", a.witness),
        a.context,
        {
          minted: [
            { leaf: a.outputs[0].output.leaf, value: first, assetId: asset },
            {
              leaf: a.outputs[1].output.leaf,
              value: input.note.value - first,
              assetId: asset,
            },
          ],
          nullifiers: a.nullifiers,
          spends: [leafIndex],
          internal: true,
        },
      );
    });
  }

  /** Joins two notes of one address into one. */
  async join(first: bigint, second: bigint): Promise<LandedAction> {
    return this.#act("join", this.spendsBy, async (state) => {
      const x = this.#note(state, first);
      const y = this.#note(state, second);
      const a = await assembleJoin({
        spending: this.#spending,
        at: await this.#spendBinding(state),
        view: await this.#chainView(state, [first, second]),
        keystore: this.#keystoreView(state),
        inputs: [x, y],
      });
      return this.#land(
        state,
        "join",
        await this.#prove("join", a.witness),
        a.context,
        {
          minted: [
            {
              leaf: a.output.output.leaf,
              value: x.note.value + y.note.value,
              assetId: x.note.assetId,
            },
          ],
          nullifiers: a.nullifiers,
          spends: [first, second],
          internal: true,
        },
      );
    });
  }

  /** Withdraws `value` of the note at `leafIndex` to `recipient` (an account without code: no withdraw intent). */
  async withdraw(
    leafIndex: bigint,
    value: bigint,
    recipient: string,
  ): Promise<LandedAction> {
    return this.#act("withdraw", this.spendsBy, async (state) => {
      const input = this.#note(state, leafIndex);
      const a = await assembleWithdraw({
        spending: this.#spending,
        at: await this.#spendBinding(state),
        view: await this.#chainView(state, [leafIndex]),
        keystore: this.#keystoreView(state),
        input,
        value,
        recipient,
        intentHash: ZeroHash,
      });
      return this.#land(
        state,
        "withdraw",
        await this.#prove("withdraw", a.witness),
        a.context,
        {
          minted: [
            {
              leaf: a.change.output.leaf,
              value: input.note.value - value,
              assetId: input.note.assetId,
            },
          ],
          nullifiers: a.nullifiers,
          spends: [leafIndex],
          recipient,
        },
      );
    });
  }

  /** Registers a keystore account on the keystore the pool's spends read now, at a free slot (random unless named),
   *  under the wallet's next registration number there. */
  async registerAccount(slot?: bigint): Promise<RegisteredAccount> {
    const { prover } = this.#deps;
    if (prover.keystoreRegister === undefined)
      throw new ClientError(
        "CONFIG",
        "this wallet's prover has no keystore registration circuit; register the account with the command-line client",
      );
    const proveRegistration = prover.keystoreRegister.bind(prover);
    return this.#act("registerAccount", "wallet", async (state) => {
      const keystore = state.spendKeystore;
      if (state.failoverUntil !== null)
        throw new ClientError(
          "CHAIN_STATE",
          `the pool reads failover keystore ${keystore} until ${isoTime(state.failoverUntil)} and then its own keystore ${state.baseKeystore} again; an account registered on the failover keystore would be unspendable after that, so register after that time`,
          {
            failoverKeystore: keystore,
            baseKeystore: state.baseKeystore,
            until: state.failoverUntil.toString(),
          },
        );
      const tree = state.keystoreTree;
      let at = slot ?? randomSlot();
      if (slot === undefined) while (tree.leaf(at) !== 0n) at = randomSlot();
      else if (tree.leaf(at) !== 0n)
        throw new ClientError(
          "NOTE_SELECTION",
          `keystore slot ${slot} on ${keystore} is taken; name another slot or omit it`,
          { slot: slot.toString(), keystore },
        );
      const here = state.restored.keystoreAccounts.filter(
        (a) => a.keystore === keystore,
      );
      const highest = here.reduce<bigint | null>(
        (h, a) => (h === null || a.n > h ? a.n : h),
        null,
      );
      const n = highest === null ? 0n : highest + 1n;
      const location = {
        chainId: this.#deps.config.chainId,
        keystore,
        n,
        slot: at,
      };
      const reg = await registerKeystoreAccount(
        this.#spending,
        location,
        highest,
      );
      const proof = await proveRegistration({
        slot: at,
        path: tree.path(at),
        accSecret: await this.#spending.keystoreSecret(
          location.chainId,
          keystore,
          n,
        ),
        spendKey: this.#spending.fullViewingKey.AK,
      });
      const ks = new Contract(keystore, KEYSTORE_ABI, this.#own().node);
      let sent: SentTransaction;
      try {
        sent = await this.#send(
          keystore,
          ks.interface.encodeFunctionData("register", [
            hexlify(proof.proof),
            proof.publicInputs,
          ]),
          "keystore register",
        );
      } catch (err) {
        const now = BigInt(await ks.getFunction("currentRoot")());
        if (now === tree.root()) throw err;
        throw new ClientError(
          "RACE",
          `keystore ${keystore} moved from the root the registration proved against (now 0x${now.toString(16)}): ${err instanceof Error ? err.message : String(err)}`,
          { keystore },
          err,
        );
      }
      return {
        action: "register",
        ...sent,
        payout: null,
        nullifiers: [],
        minted: [],
        accountId: reg.leaf.accountId,
        keystore,
        n,
        slot: at,
      };
    });
  }
}
