/**
 * A wallet client on one pool: every action reads the pool's history from its logs, restores the wallet from the seed
 * against it, assembles the action with the wallet package, proves it with the prover and lands it from the wallet's
 * own account or through a relayer. The seed and the chain give back every note, address, deposit lane and keystore
 * account, in every keystore the pool trusted, so a wiped device is the same client.
 *
 * Five things the chain cannot tell it live in `ClientDeps.store`: the addresses it gave out, the payments it built,
 * its deposit counters, the action in flight and the slot and number of each keystore registration it sent, which a
 * chain that dropped the registration no longer shows. Without a store they last as long as the session.
 */
import {
  Contract,
  getAddress,
  hexlify,
  Interface,
  toBeHex,
  type Provider,
  type TransactionReceipt,
  ZeroAddress,
  ZeroHash,
} from "ethers";
import { checkpointGasHeadroom } from "@hisoka/adaptors";
import { parseDeploymentRef } from "@hisoka/howl-protocol";
import { Fr } from "@hisoka/wallets";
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
import {
  accountId,
  gridCeil,
  KS_DEPTH,
  type KeystoreTree,
  signingKeyAt,
} from "@hisoka/wallets/keystore";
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
  assembleFeeWithdraw,
  assembleJoin,
  assembleSplit,
  assembleTransfer,
  assembleWithdraw,
  assertWitnessDelegable,
  type BoundContextWords,
  DelegationError,
  depositStatement,
  type DepositWitness,
  joinStatement,
  type JoinWitness,
  type KeystoreView,
  ownedNullifier,
  type PoolBinding,
  type RegistrationWitness,
  registrationStatement,
  type SpendChainView,
  splitStatement,
  type SplitWitness,
  transferStatement,
  type TransferWitness,
  withdrawStatement,
  type WithdrawWitness,
} from "@hisoka/wallets/tx";
import { DARK_POOL_INTERFACE, ERC20_INTERFACE, EVENT_TOPICS } from "../abi.js";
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
import type { PaidRoute } from "../submit/paid.js";
import type { SubmissionOutcome, SubmitterPort } from "../submit/ports.js";
import {
  type AccountDepth,
  ACTION_LIFETIME_BLOCKS,
  ACTION_LIFETIME_S,
  CLOCK_DRIFT_S,
  defaultAccountDepth,
  EXPIRY_GRID_S,
  EXPIRY_MARGIN_S,
  FEE_ROOM_DIVISOR,
  GAS_MARGIN_DIVISOR,
  GAS_MARGIN_FIXED,
  HISTORY_READS,
  LOOKS_AFTER,
  OWN_NODE_TIMEOUT_MS,
  type PoolConfig,
  RACE_ATTEMPTS,
  REORG_BLOCKS,
  SETTLE_TIMEOUT_MS,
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
  registrationIn,
  registrationKey,
  type RegistrationRow,
  shortReason,
} from "./history.js";
import { PoolLimits } from "./limits.js";
import { ReadNodes } from "./nodes.js";
import { bookedLine, isoTime, isTaken, landingIn } from "./landing.js";
import { assertProved, type ProvedStatement } from "./proved.js";
import { Replaced, replacementOf } from "./replaced.js";
import { askFee, newFeePayment, payExit } from "./paidAction.js";
import { RegistrationLog, type SentRegistration } from "./registrations.js";
import { sendFrom } from "./sendFrom.js";
import {
  type FeePayment,
  type Landing,
  type News,
  type OpenAction,
  WalletRows,
} from "./rows.js";

const KEYSTORE_ABI = [
  "function register(bytes proof, bytes32[] publicInputs)",
  "function currentRoot() view returns (bytes32)",
  "function rootWindow() view returns (uint256)",
];
const KEYSTORE_INTERFACE = new Interface(KEYSTORE_ABI);
const POOL_EXIT_ABI = [
  "function exitState() view returns (uint256 hardPausedUntil, uint256 nextHardPauseAt, uint256 pauseEpoch, uint256 kernelSunsetAt, bool kernelFrozen, uint256 closureEndsAt, uint256 suspendedExits)",
];
const POOL_VERIFIER_ABI = [
  "function verifier(uint256 circuitId) view returns (address)",
];
const VERIFIER_ABI = [
  "function verify(bytes proof, bytes32[] publicInputs) view returns (bool)",
];
/** CircuitIds.sol CIRCUIT_DEPOSIT. */
const CIRCUIT_DEPOSIT = 0n;
const ERC20_ABI = [
  "function allowance(address owner, address spender) view returns (uint256)",
  "function balanceOf(address account) view returns (uint256)",
];

/**
 * Proving, injected so the runtime stays free of any proving backend: the embedder wires `@hisoka/prover` (or a remote
 * prover it trusts with the witness) to these. The client compares every public word of an answer with its own before
 * it sends anything, so a prover never chooses what lands.
 */
export interface ClientProver {
  /** `device`: the witness stays on the wallet's own machine. Anything else is a prover the wallet does not run, which
   *  needs `ClientDeps.delegation` and gets only the witnesses `assertWitnessDelegable` lets out on those terms. */
  readonly runsOn: "device" | "remote";
  deposit(witness: DepositWitness): Promise<ProvedStatement>;
  transfer(witness: TransferWitness): Promise<ProvedStatement>;
  split(witness: SplitWitness): Promise<ProvedStatement>;
  join(witness: JoinWitness): Promise<ProvedStatement>;
  withdraw(witness: WithdrawWitness): Promise<ProvedStatement>;
  /** Needed only to register a keystore account; a browser wallet leaves it out. */
  keystoreRegister?(witness: RegistrationWitness): Promise<ProvedStatement>;
}

/** What a wallet accepts when it hands witnesses to a prover it does not run. */
export interface DelegationTerms {
  /** How long after the synced block an action may still land; at most the keystore's root window, and never longer
   *  than an action lives anyway. */
  readonly actionLifetimeSeconds: bigint;
  /** Lets out witnesses that carry an account's `acc_secret` (its spends and its registration). */
  readonly revealAccountSecret: boolean;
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
  /** An exit named its price, in `token`'s smallest unit; the fee is proven next and nothing is sent yet. */
  | { readonly step: "fee"; readonly token: string; readonly amount: bigint }
  | {
      readonly step: "sending";
      readonly action: PoolStatement;
      readonly by: "wallet" | "relayer" | "exit";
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
  /** Exits that land a payment or a withdraw for a fee from another note of the wallet, when a call names one. */
  readonly paid?: PaidRoute;
  readonly config: PoolConfig;
  readonly seed: SeedRoot;
  readonly prover: ClientProver;
  /** Required for a prover that does not run on this device. */
  readonly delegation?: DelegationTerms;
  /** How deep a registration must be before its account is paid; `defaultAccountDepth` of the chain when omitted. */
  readonly accountDepth?: AccountDepth;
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
  /** Where the rows put every keystore registration the history holds, by keystore and slot. */
  readonly registrationBlocks: ReadonlyMap<string, RegistrationRow>;
  /** The block each nullifier of the pool was spent in. */
  readonly spentAt: CheckedHistory["spentAt"];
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
  /** What a note of the wallet paid the exit that landed it; absent when no fee was offered. */
  readonly fee?: bigint;
  readonly nullifiers: readonly bigint[];
  readonly minted: readonly MintedForWallet[];
}

/** The note that pays the exit which lands an action, and the most it may pay. */
export interface FeeOffer {
  /** Its leaf index; another note than the action's own. */
  readonly leaf: bigint;
  readonly max: bigint;
}

/** What an exit asks now, and a limit with room for the price to move before the action is proven. */
export interface FeeQuote {
  readonly fee: bigint;
  readonly max: bigint;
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
  "txHash" | "blockNumber" | "gasUsed" | "payout" | "fee"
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

/** A note by its place and its leaf: a reorganisation can put another one there. */
const noteId = (
  { history }: CheckedHistory,
  { action, leafIndex }: RestoredAccount["heldApart"][number],
): string =>
  `${leafIndex}:${history.actions[action].outputs.find((o) => o.leafIndex === leafIndex)?.leaf}`;

/** The notes found for the wallet whose words do not make them its own: a history source may take them for its fault. */
const unopenable = (
  checked: CheckedHistory,
  { heldApart }: RestoredAccount,
): string[] =>
  heldApart
    .filter(
      ({ reason }) =>
        reason === "DOES_NOT_OPEN" || reason === "OWNER_NOT_THIS_ADDRESS",
    )
    .map((row) => noteId(checked, row));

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

const isRevert = (cause: unknown): boolean =>
  revertData(cause) !== null ||
  (cause as { code?: unknown } | null)?.code === "CALL_EXCEPTION";

/** Whether an action that ends in `err` will not follow its approval any more: an open one still may. */
const isOver = (err: ClientError): boolean =>
  err.code !== "UNCONFIRMED" && err.code !== "RACE";

const lacksGas = (cause: unknown): boolean =>
  (cause as { code?: unknown } | null)?.code === "INSUFFICIENT_FUNDS" ||
  /insufficient funds/i.test(nodeReason(cause));
const noGas = (what: string, cause?: unknown): ClientError =>
  new ClientError(
    "NO_GAS",
    `${what}: your account has too little ETH for the network fee, so it was not sent`,
    { step: what },
    cause,
  );

const outcomeText = (o: SubmissionOutcome): string =>
  `${o.status}${"detail" in o ? `: ${o.detail}` : ""}${"reason" in o ? `: ${o.reason}` : ""}`;

const REPEAT_FROM_NOTE =
  "repeat it from the same note, so that only one of the two can land, since anyone who saw the call may still send it";

/** What a refusal of the exits means for `open`. The stage is the last exit's: an earlier one saw the call as soon as a
 *  fee was proven for it, in this try or in one before it (`again`), whose result is still open. */
function unpaid(
  { action, expiry }: OpenAction,
  { maxFee, quotes }: FeePayment,
  { detail, stage }: Extract<SubmissionOutcome, { status: "not-sent" }>,
  again: boolean,
): ClientError {
  const tooHigh = stage === "fee-cap";
  const asked = `the exit asks more than the ${maxFee} agreed to`;
  const told = again
    ? `${tooHigh ? `${asked}, and ` : ""}this try was not paid (${detail}); an earlier one may still land until ${isoTime(expiry)}, and the wallet starts nothing new until then; send it again ${tooHigh ? "when the price has fallen" : "to have it landed sooner"}`
    : quotes.length > 0
      ? `${tooHigh ? asked : "it was not paid"}: ${detail}; ${REPEAT_FROM_NOTE}`
      : tooHigh
        ? `${asked}, and nothing was sent (${detail}); ask for its fee again`
        : `nothing was sent and no fee was paid (${detail}); try again`;
  return new ClientError(
    tooHigh ? "FEE_TOO_HIGH" : "SUBMISSION",
    `${action}: ${told}`,
    {
      statement: action,
      status: "not-sent",
      stage,
      ...(tooHigh ? { maxFee: maxFee.toString() } : {}),
    },
  );
}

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

/** Whether the account's key is this wallet's now and at the next hour boundary, where its next spend may already
 *  prove under a scheduled key. */
const liveKeyIsOurs = (a: RestoredKeystoreAccount, time: bigint): boolean =>
  signingKeyAt(a.leaf, gridCeil(time)) === "scheduled"
    ? a.seedKey.scheduled === true
    : a.seedKey.stored;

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
  readonly #registrations: RegistrationLog;
  readonly #accountDepth: AccountDepth;
  #account: OwnAccount | null = null;
  #connects = 0;
  #attempts: PaymentAttemptLog | null = null;
  #rowsTaken = false;
  /** Where a sync reads first, until the pool or its plain logs contradict it: from then on `#sourceLeft` says why not. */
  #source: ClientHistorySource | undefined;
  #sourceLeft: string | undefined;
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
    this.#source = deps.history;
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
    this.#registrations = new RegistrationLog(ownRows, deps.config);
    this.#accountDepth =
      deps.accountDepth ?? defaultAccountDepth(deps.config.chainId);
  }

  /** Opens a session for account 0 of `deps.seed`, refusing a provider on another chain than the config's and a prover
   *  on another machine without delegation terms. */
  static async open(deps: ClientDeps): Promise<HowlClient> {
    const { config } = deps;
    if (deps.prover.runsOn !== "device" && deps.delegation === undefined)
      throw new ClientError(
        "CONFIG",
        "the prover does not run on this device; pass the delegation terms its witnesses may leave on",
      );
    const depth = deps.accountDepth ?? 0;
    if (depth !== "finalized" && (!Number.isSafeInteger(depth) || depth < 0))
      throw new ClientError(
        "CONFIG",
        `the account depth ${depth} is neither "finalized" nor a block count`,
        { accountDepth: String(depth) },
      );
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
    source: ClientHistorySource | undefined = this.#source,
    quiet = false,
  ): Promise<ClientState> {
    // A balance read beside a payment is no step of it.
    if (!quiet) this.#tell({ step: "reading" });
    const minBlock = this.#landedThrough;
    let servedReason = source === undefined ? this.#sourceLeft : undefined;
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
    return this.#syncLogs(servedReason);
  }

  async #syncLogs(servedReason?: string): Promise<ClientState> {
    const { block, checked } = await this.#fromLogs(this.#landedThrough);
    const restored = await this.#restore(checked);
    await this.#rows
      .holdApart(unopenable(checked, restored))
      .catch((cause: unknown) =>
        this.#deps.log(`  rows not stored: ${shortReason(cause)}`),
      );
    return this.#stateAt(block, checked, restored, {
      servedBy: "logs",
      ...(servedReason === undefined ? {} : { servedReason }),
    });
  }

  /** `state`, or one read from plain logs when a history source served it: for what must not rest on a source's word. */
  async #onLogs(state: ClientState): Promise<ClientState> {
    return state.servedBy === "logs" ? state : this.#syncLogs();
  }

  /** Reads plain logs from now on, for as long as this session lasts. */
  #leaveSource(why: string): void {
    if (this.#source === undefined) return;
    this.#source = undefined;
    this.#sourceLeft = why;
    this.#deps.log(`  reading plain logs from now on: ${why}`);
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
    // The pool's own rows do not open these either, so the source is not to blame for them.
    const known = await this.#rows.heldApart();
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
              heldApart: restored.heldApart
                .filter((row) => !known.has(noteId(history, row)))
                .map(({ leafIndex, reason }) => ({ leafIndex, reason })),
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
    { history, tree, saved, registrations, spentAt }: CheckedHistory,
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
      registrationBlocks: registrations,
      spentAt,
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
    const synced = await this.sync(undefined, true);
    const given = await this.#rows.nextGiven();
    // A source that hides a payment would have the address it went to given out again.
    const state = given === null ? await this.#onLogs(synced) : synced;
    const used = state.restored.nextAddress;
    const d = given !== null && given > used ? given : used > 0n ? used : 1n;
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

  /** The wallet's next unused address, in its key form or in the form of a keystore account it holds whose live key is
   *  this wallet's and whose registration is settled. */
  async nextAddress(
    state: ClientState,
    accountId?: bigint,
  ): Promise<IssuedAddress> {
    if (accountId !== undefined) {
      await this.#assertSettled(state, accountId);
      await this.#assertLiveKeyIsOurs(state, accountId);
    }
    const d = (await this.#onLogs(state)).restored.nextAddress;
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
   *  them. Notes that arrived after it, anyone's, change nothing. Saves a root first when one of the notes is newer; for
   *  a spend an exit lands, only a relayer may. */
  async #chainView(
    state: ClientState,
    inputs: readonly bigint[],
    byExit = false,
  ): Promise<SpendChainView> {
    const { leafCount } = state.saved;
    const root = toBeHex(state.saved.root, 32);
    if (inputs.some((leaf) => leaf >= BigInt(leafCount))) {
      if (byExit && this.#deps.submitter === undefined)
        throw new ClientError(
          "NOTE_SELECTION",
          "a note is newer than the pool's last saved root. Without a relayer only the public account could save one, and the spend that names that root would show the account beside it, so nothing was sent; the pool saves one itself with its next action ten minutes after the last, so try again then, or send without a fee",
          { leafCount: leafCount.toString() },
        );
      this.#deps.log("  saving a root over the newest notes");
      this.#tell({ step: "saving-root" });
      await this.#checkpoint(
        state,
        inputs.reduce((h, i) => (i > h ? i : h), 0n),
      );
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
  async #checkpoint(state: ClientState, newest: bigint): Promise<void> {
    const call = {
      to: this.#deps.config.pool,
      data: DARK_POOL_INTERFACE.encodeFunctionData("checkpoint"),
    };
    const { submitter } = this.#deps;
    if (submitter === undefined) {
      const leafCount = BigInt(state.tree.nextLeafIndex);
      try {
        await this.#send(
          call.to,
          call.data,
          "checkpoint",
          checkpointGasHeadroom(leafCount) + NEW_STORAGE_GAS,
        );
      } catch (err) {
        if (err instanceof ClientError && err.code === "DECLINED") throw err;
        const { saved, now } = await this.#readAfter(err, async () => ({
          saved: (
            await this.#view<[string, bigint, bigint]>(
              "latestCheckpoint",
              [],
              "latest",
            )
          )[1],
          now: await this.#view<bigint>("getNextLeafIndex", [], "latest"),
        }));
        if (saved > newest) return;
        if (now === leafCount) throw err;
        throw new ClientError(
          "RACE",
          `the checkpoint failed while the tree went from ${leafCount} to ${now} leaves: ${err instanceof Error ? err.message : String(err)}`,
          { leafCount: now.toString() },
          err,
        );
      }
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

  /** Sends a transaction from the wallet's own account over that account's own node, and waits for its receipt. Its gas
   *  limit is the estimate, a quarter and a fixed part more, and `headroom`: a transaction that lands first can move the
   *  state the estimate ran on. One its account sped up counts under the new hash. */
  async #send(
    to: string,
    data: string,
    what: string,
    headroom = 0n,
  ): Promise<SentTransaction> {
    const own = this.#own();
    await this.#requireOwnNetwork(own);
    let gasLimit: bigint;
    try {
      const estimate = await this.#ownAnswer(
        own.node.estimateGas({ from: own.from, to, data }),
        "the gas estimate",
      );
      gasLimit =
        estimate + estimate / GAS_MARGIN_DIVISOR + GAS_MARGIN_FIXED + headroom;
    } catch (cause) {
      if (lacksGas(cause)) throw noGas(what, cause);
      throw new ClientError(
        "SUBMISSION",
        `${what}: the node gave no gas estimate, so it was not sent (${nodeReason(cause)})`,
        { step: what, to },
        cause,
      );
    }
    const sentBefore = await this.#ownAnswer(
      own.node.getTransactionCount(own.from, "latest"),
      "the account's transactions",
    ).catch(() => null);
    let txHash: string;
    try {
      txHash = await this.#before(
        sendFrom(own.signer, {
          to,
          data,
          gasLimit,
          chainId: this.#deps.config.chainId,
        }),
      );
    } catch (cause) {
      if (isDeclined(cause))
        throw new ClientError(
          "DECLINED",
          `${what}: your account did not send it (${nodeReason(cause)})`,
          { step: what },
          cause,
        );
      if (lacksGas(cause)) throw noGas(what, cause);
      throw new ClientError(
        "UNCONFIRMED",
        `${what}: the node returned no transaction hash, so whether it was sent is unknown (${nodeReason(cause)}); look at the account's transactions before you repeat it`,
        { step: what },
        cause,
      );
    }
    let receipt: TransactionReceipt;
    let sent = txHash;
    try {
      receipt = await this.#included(own, what, txHash, {
        to,
        data,
        sentBefore,
      });
    } catch (cause) {
      if (!(cause instanceof Replaced)) throw cause;
      await this.#sawBlock(cause.receipt.blockNumber);
      if (cause.cancelled)
        throw new ClientError(
          "SUBMISSION",
          `${what}: transaction ${txHash} can no longer land, since its account sent ${cause.receipt.hash} in its place`,
          { step: what, txHash, replacedBy: cause.receipt.hash },
        );
      receipt = cause.receipt;
      sent = receipt.hash;
    }
    await this.#sawBlock(receipt.blockNumber);
    if (receipt.status !== 1)
      throw new ClientError(
        "SUBMISSION",
        `${what}: transaction ${sent}${sent === txHash ? "" : `, sent in place of ${txHash},`} reverted on chain, and its gas is spent`,
        { step: what, txHash: sent },
      );
    return {
      txHash: sent,
      blockNumber: receipt.blockNumber,
      gasUsed: receipt.gasUsed,
    };
  }

  /** What the chain shows after `failure`, which stays what the caller is told when the chain cannot be read. */
  async #readAfter<T>(failure: unknown, read: () => Promise<T>): Promise<T> {
    try {
      return await read();
    } catch (cause) {
      if (!(failure instanceof ClientError)) throw failure;
      throw new ClientError(
        failure.code,
        `${failure.sentence}; the chain could not be read after it (${nodeReason(cause)})`,
        failure.context,
        failure,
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

  /** The state that says what became of `actions`: `read` when it shows each of them landed, and else one from plain logs,
   *  since a source can hide a payment or show one that never was. The action in hand is left to its own call. */
  async #judging(
    read: ClientState,
    actions: readonly OpenAction[],
  ): Promise<ClientState> {
    if (read.servedBy === "logs") return read;
    const leaves = new Set(
      read.history.actions.flatMap((a) => a.outputs.map((o) => o.leaf)),
    );
    const shown = (a: OpenAction): boolean =>
      a.state === "landed" &&
      a.leaves.every((l) => leaves.has(l)) &&
      a.nullifiers.every((n) => read.spentAt.has(n));
    if (actions.every((a) => shown(a) || a.call.data === this.#inHand))
      return read;
    const state = await this.#syncLogs();
    const hidden = (n: bigint): boolean =>
      !read.spentAt.has(n) &&
      (state.spentAt.get(n) ?? Number.POSITIVE_INFINITY) <= read.block;
    if (actions.some((a) => a.nullifiers.some(hidden)))
      this.#leaveSource("it did not show that a note is spent");
    return state;
  }

  /** Holds every action sent against the chain, and gives the state that decided: `read`, or a newer one. */
  async #review(read: ClientState): Promise<ClientState> {
    const actions = await this.#rows.actions();
    if (actions.length === 0) return read;
    const state = await this.#judging(read, actions);
    const chainTime = await this.#timeOf(state.block);
    const spent = new Set(state.history.actions.flatMap((a) => a.nullifiers));
    const minted = state.history.actions.map(
      (a) => new Set(a.outputs.map((o) => o.leaf)),
    );
    for (const a of actions) {
      if (state.servedBy !== "logs" && a.state !== "landed") continue;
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
      if (shows && !isTaken(landing)) {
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
      if (!beaten && !this.#expired(a, state.block, chainTime)) {
        if (
          a.state === "open" &&
          a.fee !== undefined &&
          a.call.data !== this.#inHand &&
          spent.has(a.fee.nullifier)
        ) {
          await this.#rows.refuse(a);
          this.#deps.log(
            `  the ${a.action} sent earlier lost the note that was to pay its fee; a repeat takes its own note first`,
          );
        }
        continue;
      }
      // Another read may have settled it, and a new deposit may hold its counter by now.
      if (await this.#rows.settle(a, null)) await this.#rows.free(a.reserved);
      this.#deps.log(
        `  the ${a.action} sent earlier ${beaten ? "lost its note to another one" : "expired"} and can no longer land`,
      );
    }
    return state;
  }

  /** Whether the pool refuses `a` for its age. One node's clock is not enough to give it up: the device's has to agree,
   *  or enough blocks to have passed. */
  #expired(a: OpenAction, block: number, chainTime: bigint): boolean {
    return (
      chainTime > a.expiry + EXPIRY_MARGIN_S &&
      (this.#now() > a.expiry || block > a.fromBlock + ACTION_LIFETIME_BLOCKS)
    );
  }

  /** `work` of `who`, or a failure once an action has lived its time: an account or an exit that never answers holds the
   *  wallet no longer than that. Counted from now, since the device's clock may be off. */
  #before<T>(work: Promise<T>, who = "your account"): Promise<T> {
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
      throw new Error(`${who} gave no answer in time`);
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

  /** Runs `work` as the session's one action: refuses while another one runs, so no try is ever paid beside its
   *  retry. */
  async #alone<T>(
    what: string,
    sentBy: "wallet" | "relayer",
    work: () => Promise<T>,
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
      return await work();
    } finally {
      this.#running = null;
    }
  }

  /** A fresh state to build `what` on, refused while an action sent earlier may still land. A spend names the notes it
   *  `picked`: when a reorganisation put another note at one of their leaves, that is said first. */
  async #fresh(
    what: string,
    picked?: ReadonlyMap<bigint, bigint>,
  ): Promise<ClientState> {
    const read = await this.sync();
    if (picked !== undefined) this.#assertPicked(read, picked);
    const state = await this.#review(read);
    if (picked !== undefined && state !== read)
      this.#assertPicked(state, picked);
    const open = await this.#rows.openAction();
    if (open !== null) throw stillOpen(what, open);
    await this.#refuseRepeat(what);
    return state;
  }

  /** Runs one action at a time, again on a fresh state when another user's transaction moved the one it was built on.
   *  A spend of the notes at `leaves` stays, through every attempt, on the notes the first attempt found there. */
  async #act<T>(
    what: string,
    sentBy: "wallet" | "relayer",
    action: (state: ClientState) => Promise<T>,
    leaves: readonly bigint[] = [],
  ): Promise<T> {
    const picked = new Map<bigint, bigint>();
    return this.#alone(what, sentBy, () =>
      this.#retrying(what, async () => {
        const state = await this.#fresh(what, picked);
        for (const i of leaves) {
          const note = HowlClient.unspent(state).find((n) => n.leafIndex === i);
          if (note !== undefined) picked.set(i, note.leaf);
        }
        return action(state);
      }),
    );
  }

  /** Holds each picked leaf to the note first seen there. */
  #assertPicked(state: ClientState, picked: ReadonlyMap<bigint, bigint>): void {
    for (const [i, leaf] of picked) {
      const there = state.restored.notes.find((n) => n.leafIndex === i);
      if (there?.leaf === leaf) continue;
      throw new ClientError(
        "NOTE_SELECTION",
        there === undefined
          ? `leaf ${i} no longer holds a note of this wallet since a reorganisation; pick the note again`
          : `leaf ${i} holds another note since a reorganisation; pick the note again`,
        { leafIndex: i.toString() },
      );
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

  /** What an action is bound to: this pool, `submitter` as the only sender or anyone, and 30 minutes, or less when a prover on another machine may hold the witness no longer, or when `payee` stops taking payments sooner. */
  async #binding(
    state: ClientState,
    submitter: string,
    payee?: PaymentAddress,
  ): Promise<PoolBinding> {
    const { config, prover, delegation } = this.#deps;
    let expiry = await this.#expiryAt(state);
    if (prover.runsOn !== "device" && delegation !== undefined) {
      const leaves =
        (await this.#timeOf(state.block)) + delegation.actionLifetimeSeconds;
      if (leaves < expiry) expiry = leaves;
    }
    const until = payee?.expiry ?? null;
    if (until !== null && until < expiry) expiry = until;
    return {
      chainId: config.chainId,
      pool: config.pool,
      submitter,
      expiry,
    };
  }

  /** A spend names the payment adapter when an exit lands it for `fee`, nobody when a relayer does, and else the
   *  wallet's own account. */
  #spendBinding(
    state: ClientState,
    fee: FeeOffer | undefined,
    payee?: PaymentAddress,
  ): Promise<PoolBinding> {
    const submitter =
      fee !== undefined
        ? getAddress(this.#paidRoute().adapter)
        : this.#deps.submitter !== undefined
          ? ZeroAddress
          : this.#own().from;
    return this.#binding(state, submitter, payee);
  }

  #paidRoute(): PaidRoute {
    const { paid } = this.#deps;
    if (paid === undefined)
      throw new ClientError(
        "CONFIG",
        "this wallet was opened without exits that take a fee, and nothing was sent",
      );
    return paid;
  }

  /** The token a fee is paid in, or null without a paid route. */
  get feeToken(): string | null {
    const { paid } = this.#deps;
    return paid === undefined ? null : getAddress(paid.feeToken);
  }

  /** Asks an exit for its price of a payment or a withdraw. Nothing is proven, and no note is named. */
  async quoteFee(statement: "transfer" | "withdraw"): Promise<FeeQuote> {
    const route = this.#paidRoute();
    const { chainId, pool } = this.#deps.config;
    const fee = await askFee(
      route,
      { chainId, pool },
      statement,
      await this.#view<bigint>("getNextLeafIndex", [], "latest"),
    );
    return { fee, max: fee + fee / FEE_ROOM_DIVISOR + 1n };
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

  /** Hands a witness to the prover once it may leave for where that runs, and returns the proof once its statement is
   *  the wallet's own `words`. */
  async #prove(
    state: ClientState,
    action: PoolStatement | "keystore register",
    leaving: Parameters<typeof assertWitnessDelegable>[0],
    words: readonly bigint[],
    prove: (prover: ClientProver) => Promise<ProvedStatement>,
  ): Promise<ProvedStatement> {
    const { prover, delegation } = this.#deps;
    if (prover.runsOn !== "device") {
      const window = await this.#nodes.ask(
        "the keystore's root window",
        (node) =>
          new Contract(state.spendKeystore, KEYSTORE_ABI, node).getFunction(
            "rootWindow",
          )() as Promise<bigint>,
      );
      if (
        !("accSecret" in leaving) &&
        delegation !== undefined &&
        delegation.actionLifetimeSeconds > window
      )
        throw new ClientError(
          "DELEGATION",
          `${action}: the delegation lets an action live ${delegation.actionLifetimeSeconds} s, and keystore ${state.spendKeystore} accepts a root for ${window} s; shorten it`,
          { action, window: window.toString() },
        );
      try {
        assertWitnessDelegable(
          leaving,
          await this.#timeOf(state.block),
          window,
          { revealAccountSecret: delegation?.revealAccountSecret === true },
        );
      } catch (err) {
        if (!(err instanceof DelegationError)) throw err;
        throw new ClientError(
          "DELEGATION",
          `${action}: ${err.message}`,
          { action },
          err,
        );
      }
    }
    if (action !== "keystore register") this.#tell({ step: "proving", action });
    let answer: ProvedStatement;
    try {
      answer = await prove(prover);
    } catch (cause) {
      throw new ClientError(
        "PROVER",
        `the proof was not made, and no ${action} was sent (${nodeReason(cause)}); try again`,
        { statement: action },
        cause,
      );
    }
    return assertProved(action, answer, words);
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
      readonly fee?: {
        readonly offer: FeeOffer;
        readonly view: SpendChainView;
      };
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
    const paying =
      about.fee === undefined
        ? undefined
        : await this.#feeNote(state, about.fee.offer.leaf, about.fee.view);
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
      relayed: context.submitter === ZeroAddress || paying !== undefined,
      fromBlock: state.block + 1,
      ...(state.servedBy === "logs" || nullifiers.length === 0
        ? {}
        : { unspentAt: state.block }),
      internal: about.internal ?? false,
      takenOnce: about.takenOnce ?? false,
      state: "open",
      landedAt: null,
      ...(about.fee === undefined || paying === undefined
        ? {}
        : {
            fee: newFeePayment(
              { leaf: about.fee.offer.leaf, nullifier: paying.nullifier },
              about.fee.offer.max,
            ),
          }),
    };
    const relayer =
      paying !== undefined && about.fee !== undefined
        ? this.#exits(state, open, paying, about.fee.view)
        : open.relayed
          ? this.#deps.submitter
          : undefined;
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

  async #feeNote(
    state: ClientState,
    leaf: bigint,
    view: SpendChainView,
  ): Promise<{ readonly note: RestoredNote; readonly nullifier: bigint }> {
    const { chainId, pool } = this.#deps.config;
    const note = await this.#note(state, leaf);
    const token = BigInt(this.#paidRoute().feeToken);
    if (note.note.assetId !== assetId(token, chainId))
      throw new ClientError(
        "NOTE_SELECTION",
        `the note at leaf ${leaf} is not of the token the exits take (${getAddress(toBeHex(token, 20))}), so it cannot pay the fee; nothing was sent`,
        { leafIndex: leaf.toString() },
      );
    return {
      note,
      nullifier: await ownedNullifier(
        this.#spending.fullViewingKey,
        { chainId, pool },
        note,
        view.ring.byX(note.note.cMintX),
      ),
    };
  }

  /** The paid exits as the submitter of `open`: `paying` pays them, proven against `view` once they named the fee. */
  #exits(
    state: ClientState,
    open: OpenAction,
    paying: { readonly note: RestoredNote },
    view: SpendChainView,
  ): SubmitterPort {
    const route = this.#paidRoute();
    const { chainId, pool } = this.#deps.config;
    const at = { chainId, pool };
    const submitter = getAddress(route.adapter);
    let fee = open.fee as FeePayment;
    let told = false;
    return {
      sender: "relayer",
      submit: (call) =>
        payExit(
          {
            route,
            at,
            fee,
            holds: paying.note.note.value,
            leaves: open.leaves.length,
            leafCount: () =>
              this.#view<bigint>("getNextLeafIndex", [], "latest"),
            chainTime: async () => this.#timeOf(await this.#headAtLeast(0)),
            proveFee: async (ask) => {
              this.#tell({
                step: "fee",
                token: getAddress(route.feeToken),
                amount: ask.amount,
              });
              const a = await assembleFeeWithdraw({
                spending: this.#spending,
                at: { ...at, submitter, expiry: open.expiry },
                view,
                keystore: this.#keystoreView(state),
                input: paying.note,
                value: ask.amount,
                adapter: ask.adapter,
                paired: ask.paired,
              });
              const proof = await this.#prove(
                state,
                "withdraw",
                a,
                withdrawStatement(a, view.root),
                (p) => p.withdraw(a.witness),
              );
              if (!told)
                this.#tell({
                  step: "sending",
                  action: open.action,
                  by: "exit",
                });
              told = true;
              const [first, second] = a.context.record;
              return {
                proof: hexlify(proof.proof),
                publicInputs: proof.publicInputs,
                context: {
                  submitter: a.context.submitter,
                  expiry: a.context.expiry,
                  record: [first, second],
                },
              };
            },
            remember: (fields) => {
              fee = { ...fee, ...fields };
              return this.#rows.update(open, { fee });
            },
            log: this.#deps.log,
          },
          call,
        ),
    };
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
    // An exit's price comes first: `#exits` tells of the sending once the fee is proven.
    if (open.fee === undefined)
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
          : open.fee === undefined
            ? await this.#answered(relayer.submit(open.call, context))
            : await this.#before(
                relayer.submit(open.call, context),
                "the exits",
              );
    } catch (cause) {
      outcome = {
        status: "unknown",
        detail: nodeReason(cause),
        resumeToken: null,
      };
    }
    if (open.fee !== undefined) open = await this.#asStored(open);
    let seen: ReturnType<typeof landingIn> = null;
    if (outcome.status === "reverted") seen = await this.#look(open);
    if (
      outcome.status === "not-sent" ||
      (outcome.status === "reverted" && !open.relayed && seen === null)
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
        read !== null && !isTaken(read)
          ? read
          : receipt === null
            ? await this.#seenInLog(open)
            : await this.#look(open);
    } else if (outcome.status !== "reverted")
      seen =
        relayer === undefined
          ? await this.#look(open)
          : await this.#seenInLog(open);
    if (
      isTaken(seen) ||
      (seen === null &&
        open.unspentAt !== undefined &&
        (await this.#taken(open)) === "own")
    )
      return this.#spentBefore(open);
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

  /** `open` as its row stands now, with the fees proven for it since. */
  async #asStored(open: OpenAction): Promise<OpenAction> {
    return (
      (await this.#rows.actions()).find(
        (a) => a.call.data === open.call.data,
      ) ?? open
    );
  }

  /** What the chain shows as spent: a note of `open` itself, or only the one that was to pay its fee. */
  async #taken(open: OpenAction): Promise<"own" | "fee" | null> {
    try {
      const { spentAt } = await this.#syncLogs();
      if (open.nullifiers.some((n) => spentAt.has(n))) return "own";
      return open.fee !== undefined && spentAt.has(open.fee.nullifier)
        ? "fee"
        : null;
    } catch (cause) {
      this.#deps.log(`  ${shortReason(cause)}`);
      return null;
    }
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
    // An exit's refusal names no reason of the pool's: the EntryPoint drops it.
    const taken = open.fee === undefined ? null : await this.#taken(open);
    if (errorName.errorName === "NullifierAlreadySpent" || taken === "own")
      return this.#spentBefore(open);
    if (taken === "fee") {
      await this.#rows.refuse(open);
      throw new ClientError(
        "NOTE_SPENT",
        `${action}: the note that was to pay the fee was spent by another action, so this try was not paid; ${REPEAT_FROM_NOTE}`,
        { statement: action },
      );
    }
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
        `${action}: your account did not send it (${outcome.detail})`,
        { statement: action },
      );
    if (open.fee !== undefined && outcome.status === "not-sent")
      throw unpaid(open, open.fee, outcome, again);
    throw new ClientError(
      "SUBMISSION",
      `${action}: ${outcomeText(outcome)}${open.relayed ? `; ${REPEAT_FROM_NOTE}` : ""}`,
      { statement: action, status: outcome.status, ...errorName },
    );
  }

  async #beaten(open: OpenAction, state: ClientState): Promise<ClientError> {
    const { action } = open;
    const seen = await this.#findInLog(open, state.block).catch(() => null);
    const by = isTaken(seen) ? seen.takenBy : null;
    if (isTaken(seen) && seen.alike === true)
      return new ClientError(
        "EARLIER_LANDED",
        `${action}: transaction ${by} had done the same from the same note before this one was made, and nothing new was sent; look at it, and ask again if you want another one`,
        { statement: action, txHash: seen.takenBy },
      );
    return new ClientError(
      "NOTE_SPENT",
      `${action}: another action spent its note${by === null ? "" : ` in transaction ${by}`}, so this ${action} can no longer land; look at what that one did before you repeat it, since it may be an earlier attempt`,
      { statement: action, ...(by === null ? {} : { spentIn: by }) },
    );
  }

  /** The pool says a note of `open` is spent. By what decides: by this very call, then it landed; by another one, then the
   *  caller picks its notes again; and until that shows, nothing else may pay in its place. */
  async #spentBefore(open: OpenAction): Promise<Handed> {
    const { action } = open;
    await this.#rows.update(open, { state: "refused" });
    this.#nodes.leave("it did not show that a note is spent");
    this.#leaveSource("it did not show that a note is spent");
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
      if (spent) throw await this.#beaten(open, state);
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

  /** The receipt of transaction `txHash`, which carried `call`, once it is in a block. A missed answer is asked again;
   *  throws `Replaced` when the account sent another transaction in its place, and `UNCONFIRMED` when none shows in
   *  time. */
  async #included(
    own: OwnAccount,
    what: string,
    txHash: string,
    call: Parameters<typeof replacementOf>[2],
  ): Promise<TransactionReceipt> {
    const deadline = Date.now() + this.#deps.receiptTimeoutMs;
    const replacement = replacementOf(own, txHash, call);
    for (;;) {
      let away: string | null = null;
      try {
        const receipt = await this.#ownAnswer(
          own.node.getTransactionReceipt(txHash),
          "the receipt",
        );
        if (receipt !== null) return receipt;
      } catch (cause) {
        away = nodeReason(cause);
      }
      const replaced = await this.#ownAnswer(
        replacement(),
        "the account's transactions",
      ).catch(() => null);
      if (replaced !== null) throw replaced;
      if (Date.now() >= deadline)
        throw new ClientError(
          "UNCONFIRMED",
          away === null
            ? `${what}: transaction ${txHash} is not in a block yet, and it may still land; wait for it, then try again`
            : `${what}: transaction ${txHash} was sent and its outcome is unknown (${away}); look it up before you repeat it`,
          { step: what, txHash },
        );
      await pause(this.#deps.receiptPollMs);
    }
  }

  /** One look for `open` in the pool's own log. */
  async #look(open: OpenAction): Promise<ReturnType<typeof landingIn>> {
    try {
      return await this.#findInLog(open, await this.#headAtLeast(0));
    } catch {
      return null;
    }
  }

  /** Waits for `open`, or what took its note, to show in the pool's own log; null when neither does in time. */
  async #seenInLog(open: OpenAction): Promise<ReturnType<typeof landingIn>> {
    const deadline = Date.now() + this.#deps.receiptTimeoutMs;
    for (;;) {
      let seen: ReturnType<typeof landingIn> = null;
      try {
        seen = await this.#findInLog(open, await this.#headAtLeast(0));
      } catch (cause) {
        // It was sent: a node that is away now does not change that.
        this.#deps.log(`  ${shortReason(cause)}`);
      }
      if (seen !== null) {
        void this.#lookOn(open);
        return seen;
      }
      if (Date.now() >= deadline) return null;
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
          "no action is waiting: the last one landed, expired or lost the note that was to pay its fee",
        );
      if (open.fee !== undefined)
        return await this.#retrying(open.action, () => this.#payAgain(open));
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

  /** Asks the exits for `open` again: its payment id, salt and fee note are the ones of the first try, so it is paid
   *  once at most, and a try that may still settle is waited for. */
  async #payAgain(open: OpenAction): Promise<LandedAction> {
    const state = await this.sync();
    const { leaf } = open.fee as FeePayment;
    const view = await this.#chainView(state, [leaf], true);
    const paying = await this.#feeNote(state, leaf, view);
    const landed = await this.#handOver(
      open,
      this.#exits(state, open, paying, view),
      {
        planId: `${open.action}-again`,
        nullifiers: [],
        commitments: open.leaves.map((l) => new Fr(l)),
      },
      true,
    );
    return { action: open.action, ...landed, nullifiers: [], minted: [] };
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

  async #note(state: ClientState, leafIndex: bigint): Promise<RestoredNote> {
    const note = HowlClient.unspent(state).find(
      (n) => n.leafIndex === leafIndex,
    );
    if (note !== undefined) return note;
    const spentIn = await this.#spentIn(state, leafIndex);
    throw new ClientError(
      "NOTE_SELECTION",
      `no unspent note of this wallet at leaf ${leafIndex}${spentIn === null ? "" : `: transaction ${spentIn} spent it, which may be an earlier attempt of this action`}`,
      {
        leafIndex: leafIndex.toString(),
        ...(spentIn === null ? {} : { spentIn }),
      },
    );
  }

  /** The transaction that spent this wallet's note at `leafIndex`, or null. Looked up in every row of the pool over a
   *  round range of blocks, and never asked for by name. */
  async #spentIn(
    state: ClientState,
    leafIndex: bigint,
  ): Promise<string | null> {
    const at = state.restored.notes.find(
      (n) => n.leafIndex === leafIndex,
    )?.spentIn;
    const [nullifier] =
      typeof at === "number" ? state.history.actions[at].nullifiers : [];
    const block =
      nullifier === undefined ? undefined : state.spentAt.get(nullifier);
    if (nullifier === undefined || block === undefined) return null;
    const { pool, startBlock } = this.#deps.config;
    const from = Math.floor(block / REORG_BLOCKS) * REORG_BLOCKS;
    try {
      const rows = await this.#logs.placed({
        address: [pool],
        fromBlock: Math.max(startBlock, from),
        toBlock: Math.min(state.block, from + REORG_BLOCKS - 1),
      });
      return (
        rows.find(
          (l) =>
            l.topics[0] === EVENT_TOPICS.NullifierSpent &&
            BigInt(l.topics[1]) === nullifier,
        )?.transactionHash ?? null
      );
    } catch (cause) {
      this.#deps.log(`  ${shortReason(cause)}`);
      return null;
    }
  }

  /** Deposits `value` of `token` to `to` (the wallet's own address when omitted) on this store's deposit lane. When the
   *  allowance is short, it approves exactly `value` to the pool once the proof is the wallet's own. Always from the
   *  wallet's own account, and bound to it: nobody else can send the proof, and after 30 minutes nobody can. An
   *  account's address is paid only when this wallet holds its live key, no other wallet's key is scheduled on it and
   *  its registration is settled. */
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
      if (account !== null) {
        await this.#assertLiveKeyIsOurs(state, account.accountId);
        this.#assertNoForeignKeyScheduled(state, account.accountId);
        await this.#assertSettled(state, account.accountId);
      }
      const own = this.#own();
      await this.#requireOwnNetwork(own);
      const lanes = state.restored.depositLanes;
      const lane = DepositLane.open(
        this.#rows.counters,
        await this.#rows.depositLane(async () =>
          laneAfterSeedRestore(
            (await this.#onLogs(state)).restored.depositLanes,
          ),
        ),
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
      let approves: boolean;
      let allowance: bigint;
      try {
        a = await assembleDeposit({
          spending: this.#spending,
          at: await this.#binding(state, own.from),
          compliance: ring.current().key,
          to: recipient,
          keystore: this.#keystoreView(state),
          reservation,
          assetId: asset,
          value,
        });
        const assembled = a;
        proof = await this.#prove(
          state,
          "deposit",
          assembled,
          depositStatement(assembled),
          (p) => p.deposit(assembled.witness),
        );
        // The approval follows the proof: a prover that answers with another statement moves no allowance.
        allowance = await this.#allowance(own, getAddress(token));
        approves = allowance < value;
        if (approves)
          await this.#approve(own, getAddress(token), allowance, value, proof);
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
        if (!approves || !(cause instanceof ClientError) || !isOver(cause))
          throw cause;
        throw await this.#withAllowance(
          cause,
          own,
          getAddress(token),
          `the approval of ${value} was sent before it`,
        );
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

  async #allowance(own: OwnAccount, token: string): Promise<bigint> {
    return this.#ownAnswer(
      new Contract(token, ERC20_ABI, own.node).getFunction("allowance")(
        own.from,
        this.#deps.config.pool,
      ) as Promise<bigint>,
      "the pool's allowance",
    );
  }

  /** Lets the pool pull `value` of `token` once its verifier accepts `proof`. A smaller allowance is set to 0 first,
   *  since some tokens change only a zero one, unless the token refuses an approval of 0. */
  async #approve(
    own: OwnAccount,
    token: string,
    allowance: bigint,
    value: bigint,
    proof: ProvedStatement,
  ): Promise<void> {
    await this.#assertVerifies("deposit", CIRCUIT_DEPOSIT, proof);
    const approval = (amount: bigint) =>
      ERC20_INTERFACE.encodeFunctionData("approve", [
        this.#deps.config.pool,
        amount,
      ]);
    const clears =
      allowance !== 0n && !(await this.#refuses(own, token, approval(0n)));
    if (clears) {
      this.#tell({ step: "approving" });
      await this.#send(token, approval(0n), "approve 0");
    } else if (allowance !== 0n)
      this.#deps.log(
        `  deposit: ${token} refuses an approval of 0, so the allowance goes from ${allowance} to ${value} in one step`,
      );
    this.#tell({ step: "approving" });
    try {
      await this.#send(token, approval(value), "approve");
    } catch (err) {
      if (!clears || !(err instanceof ClientError)) throw err;
      throw await this.#withAllowance(
        err,
        own,
        token,
        "the allowance was set to 0 before it",
      );
    }
  }

  /** Whether `to` reverts on `data` from the wallet's account; a node that gives no answer leaves that to the send. */
  async #refuses(own: OwnAccount, to: string, data: string): Promise<boolean> {
    try {
      await this.#ownAnswer(
        own.node.call({ from: own.from, to, data }),
        "an approval of 0",
      );
      return false;
    } catch (cause) {
      return isRevert(cause);
    }
  }

  /** Asks the pool's verifier of `circuit` for its verdict on `proof`, which costs no gas and needs no allowance. */
  async #assertVerifies(
    action: string,
    circuit: bigint,
    proof: ProvedStatement,
  ): Promise<void> {
    let accepted = false;
    try {
      accepted = await this.#nodes.ask("the pool's verifier", async (node) => {
        const verifier = (await new Contract(
          this.#deps.config.pool,
          POOL_VERIFIER_ABI,
          node,
        ).getFunction("verifier")(circuit)) as string;
        return (await new Contract(verifier, VERIFIER_ABI, node).getFunction(
          "verify",
        )(hexlify(proof.proof), proof.publicInputs)) as boolean;
      });
    } catch (cause) {
      if (!isRevert(cause)) throw cause;
    }
    if (!accepted)
      throw new ClientError(
        "PROOF_INVALID",
        `${action}: the pool's verifier refuses the returned proof, though its public words are this wallet's; nothing was approved or sent`,
        { action },
      );
  }

  /** `err` with what an approval did before it, `before`, and the allowance that leaves. */
  async #withAllowance(
    err: ClientError,
    own: OwnAccount,
    token: string,
    before: string,
  ): Promise<ClientError> {
    let left: bigint;
    try {
      left = await this.#allowance(own, token);
    } catch (cause) {
      return new ClientError(
        err.code,
        `${err.sentence}; ${before}, and the allowance it leaves could not be read (${nodeReason(cause)})`,
        err.context,
        err,
      );
    }
    return new ClientError(
      err.code,
      `${err.sentence}; ${before}, and the pool's allowance on ${token} is now ${left}${left === 0n ? "" : "; approve 0 if you do not deposit again"}`,
      { ...err.context, allowance: left.toString() },
      err,
    );
  }

  /** Pays `value` from the note at `leafIndex` to `payee`; the change stays with the wallet. With a `fee` an exit lands
   *  it and is paid from that other note, in the same transaction or not at all. */
  async transfer(
    leafIndex: bigint,
    payee: PaymentAddress,
    value: bigint,
    memo: [bigint, bigint],
    /** Set for a payment to the wallet itself, which moves a note and pays nobody. */
    internal = false,
    fee?: FeeOffer,
  ): Promise<LandedAction & { readonly payment: MintedForWallet }> {
    const spends = [leafIndex, ...this.#feeLeaf(leafIndex, fee)];
    return this.#act(
      internal ? "gather" : "transfer",
      fee === undefined ? this.spendsBy : "relayer",
      async (state) => {
        const input = await this.#note(state, leafIndex);
        const attempts = this.#attempts;
        if (attempts === null)
          throw new ClientError(
            "CHAIN_STATE",
            "no restore opened this session",
          );
        const view = await this.#chainView(state, spends, fee !== undefined);
        const a = await assembleTransfer({
          spending: this.#spending,
          at: await this.#spendBinding(state, fee, payee),
          view,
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
          await this.#prove(
            state,
            "transfer",
            a,
            transferStatement(a, view.root),
            (p) => p.transfer(a.witness),
          ),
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
            ...(fee === undefined ? {} : { fee: { offer: fee, view } }),
          },
        );
        return { ...landed, payment };
      },
      spends,
    );
  }

  /** The leaf of the note that pays `fee`: never the one the action spends itself. */
  #feeLeaf(spent: bigint, fee: FeeOffer | undefined): readonly bigint[] {
    if (fee === undefined) return [];
    this.#paidRoute();
    if (fee.leaf === spent)
      throw new ClientError(
        "NO_FEE_NOTE",
        `the note at leaf ${spent} cannot pay the fee of its own spend; name another note. Nothing was sent`,
        { leafIndex: spent.toString() },
      );
    return [fee.leaf];
  }

  /** Splits the note at `leafIndex` into `first` and the rest, both the wallet's. */
  async split(leafIndex: bigint, first: bigint): Promise<LandedAction> {
    return this.#act(
      "split",
      this.spendsBy,
      async (state) => {
        const input = await this.#note(state, leafIndex);
        const view = await this.#chainView(state, [leafIndex]);
        const a = await assembleSplit({
          spending: this.#spending,
          at: await this.#spendBinding(state, undefined),
          view,
          keystore: this.#keystoreView(state),
          input,
          first,
        });
        const asset = input.note.assetId;
        return this.#land(
          state,
          "split",
          await this.#prove(
            state,
            "split",
            a,
            splitStatement(a, view.root),
            (p) => p.split(a.witness),
          ),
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
      },
      [leafIndex],
    );
  }

  /** Joins two notes of one address into one. */
  async join(first: bigint, second: bigint): Promise<LandedAction> {
    return this.#act(
      "join",
      this.spendsBy,
      async (state) => {
        const x = await this.#note(state, first);
        const y = await this.#note(state, second);
        const view = await this.#chainView(state, [first, second]);
        const a = await assembleJoin({
          spending: this.#spending,
          at: await this.#spendBinding(state, undefined),
          view,
          keystore: this.#keystoreView(state),
          inputs: [x, y],
        });
        return this.#land(
          state,
          "join",
          await this.#prove(
            state,
            "join",
            a,
            joinStatement(a, view.root),
            (p) => p.join(a.witness),
          ),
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
      },
      [first, second],
    );
  }

  /** Withdraws `value` of the note at `leafIndex` to `recipient` (an account without code: no withdraw intent). With a `fee` an
   *  exit lands it and is paid from that other note, in the same transaction or not at all. */
  async withdraw(
    leafIndex: bigint,
    value: bigint,
    recipient: string,
    fee?: FeeOffer,
  ): Promise<LandedAction> {
    const spends = [leafIndex, ...this.#feeLeaf(leafIndex, fee)];
    return this.#act(
      "withdraw",
      fee === undefined ? this.spendsBy : "relayer",
      async (state) => {
        const input = await this.#note(state, leafIndex);
        const view = await this.#chainView(state, spends, fee !== undefined);
        await this.#warnOfQueue(input.note.assetId, value, recipient);
        const a = await assembleWithdraw({
          spending: this.#spending,
          at: await this.#spendBinding(state, fee),
          view,
          keystore: this.#keystoreView(state),
          input,
          value,
          recipient,
          intentHash: ZeroHash,
        });
        const landed = await this.#land(
          state,
          "withdraw",
          await this.#prove(
            state,
            "withdraw",
            a,
            withdrawStatement(a, view.root),
            (p) => p.withdraw(a.witness),
          ),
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
            ...(fee === undefined ? {} : { fee: { offer: fee, view } }),
          },
        );
        if (landed.payout !== null && landed.payout !== "unknown")
          this.#deps.log(`  withdraw: ${bookedLine(landed.payout)}`);
        return landed;
      },
      spends,
    );
  }

  /** Says before the proof when the pool would book a payout of `value` to `recipient`, or refuse it. */
  async #warnOfQueue(
    asset: bigint,
    value: bigint,
    recipient: string,
  ): Promise<void> {
    const token = getAddress(toBeHex(BigInt.asUintN(160, asset), 20));
    try {
      const { instant, total, nextWindowAt } = await this.limits.outflow(token);
      if (value <= instant) return;
      const next = isoTime(nextWindowAt);
      const cannotWait =
        (await this.limits.exitQueue()) === ZeroAddress
          ? "the pool has no exit queue"
          : (await this.#nodes.ask("the recipient's code", (node) =>
                node.getCode(recipient),
              )) === "0x"
            ? null
            : "a recipient with code is never paid from the exit queue";
      this.#deps.log(
        value > total
          ? `  withdraw: ${value} is above the ${total} that can still leave the pool in this window, so the pool refuses it until ${next}`
          : cannotWait === null
            ? `  withdraw: ${value} is above the ${instant} the pool still pays at once in this window, so all of it will wait in the exit queue; the next window starts ${next}`
            : `  withdraw: ${value} is above the ${instant} the pool still pays at once in this window and ${cannotWait}, so the pool refuses it until ${next}`,
      );
    } catch (cause) {
      this.#deps.log(
        `  withdraw: what the pool still pays at once could not be read (${nodeReason(cause)}); the payout may wait in the exit queue`,
      );
    }
  }

  /** The block a registration must sit at or below before its account is paid: the node's finalized one, or
   *  `accountDepth` below the head. */
  async settledBlock(): Promise<number> {
    if (this.#accountDepth !== "finalized")
      return Math.max(0, (await this.#headAtLeast(0)) - this.#accountDepth);
    let block: { readonly number: number } | null = null;
    let cause: unknown;
    try {
      block = await this.#nodes.ask("the finalized block", (node) =>
        node.getBlock("finalized"),
      );
    } catch (err) {
      cause = err;
    }
    if (block === null)
      throw new ClientError(
        "CHAIN_STATE",
        "the RPC names no finalized block, which a keystore registration must be under before its account is paid; use an RPC that does, or set accountDepth (--account-depth on the command line) for this chain",
        {},
        cause,
      );
    return block.number;
  }

  /** Whether the registration of `account` sits at or below the settled block, in a block still on the chain. The rows
   *  of a sync name the block; the node's own rows of that block have to hold the registration, since a history source
   *  can name any block. Reads logs and block headers only, so a node that prunes old state answers it. */
  async #isSettled(
    state: ClientState,
    account: RestoredKeystoreAccount,
  ): Promise<boolean> {
    const key = registrationKey(account.keystore, account.slot);
    const at = state.registrationBlocks.get(key);
    if (at === undefined || at.blockNumber > (await this.settledBlock()))
      return false;
    const hash = registrationIn(
      await this.#logs.placed({
        address: [account.keystore],
        fromBlock: at.blockNumber,
        toBlock: at.blockNumber,
      }),
      key,
      at,
    );
    if (hash === null) return false;
    const header = await this.#nodes.ask("the registration's block", (node) =>
      node.getBlock(at.blockNumber),
    );
    return header?.hash === hash;
  }

  /** Refuses account `id` unless its live key is this wallet's in the keystore the pool reads now and in the one it
   *  reads outside a failover, as far as they hold it: a note of any other account could not be spent from here. */
  async #assertLiveKeyIsOurs(state: ClientState, id: bigint): Promise<void> {
    const read = [...new Set([state.spendKeystore, state.baseKeystore])];
    const rows = state.restored.keystoreAccounts.filter(
      (a) => a.leaf.accountId === id && read.includes(a.heldIn),
    );
    if (rows.length > 0) {
      const time = await this.#timeOf(state.block);
      if (rows.every((a) => liveKeyIsOurs(a, time))) return;
    }
    throw new ClientError(
      "NOTE_SELECTION",
      `the live key of keystore account 0x${id.toString(16)} is not this wallet's in what the pool reads (${read.join(", ")}); a payment to it could not be spent from here`,
      { accountId: id.toString() },
    );
  }

  /** Refuses account `id` while a key that is not this wallet's is scheduled on it in a keystore the pool reads: a note
   *  paid in now would be that key's to spend once it is live. */
  #assertNoForeignKeyScheduled(state: ClientState, id: bigint): void {
    const read = [...new Set([state.spendKeystore, state.baseKeystore])];
    const taken = state.restored.keystoreAccounts.find(
      (a) =>
        a.leaf.accountId === id &&
        read.includes(a.heldIn) &&
        a.seedKey.scheduled === false,
    );
    if (taken === undefined) return;
    throw new ClientError(
      "NOTE_SELECTION",
      `another wallet's key is scheduled on keystore account 0x${id.toString(16)} in ${taken.heldIn} and goes live at ${isoTime(taken.leaf.pendingEta)}; a deposit to it now would be that key's to spend, so nothing was sent`,
      {
        accountId: id.toString(),
        keystore: taken.heldIn,
        pendingEta: taken.leaf.pendingEta.toString(),
      },
    );
  }

  async #assertSettled(state: ClientState, id: bigint): Promise<void> {
    const account = state.restored.keystoreAccounts.find(
      (a) => a.leaf.accountId === id,
    );
    if (account !== undefined && (await this.#isSettled(state, account)))
      return;
    throw new ClientError(
      "NOTE_SELECTION",
      `the registration of keystore account 0x${id.toString(16)} is ${account === undefined ? "not on chain" : "on chain but not settled"}: a reorganisation could still undo it, and a payment to it would be lost; run settleAccount first`,
      { accountId: id.toString() },
    );
  }

  /** The registrations this wallet sent to the keystore its spends read now that the chain does not show, lowest number
   *  first. None while the pool reads a failover keystore, which takes no new account from this client. */
  async #missingRegistrations(state: ClientState): Promise<SentRegistration[]> {
    if (state.failoverUntil !== null) return [];
    const held = new Set(
      state.restored.keystoreAccounts.map((a) => a.leaf.accountId),
    );
    const missing: SentRegistration[] = [];
    for (const r of await this.#registrations.all()) {
      if (r.keystore !== state.spendKeystore || held.has(r.accountId)) continue;
      const secret = await this.#spending.keystoreSecret(
        this.#deps.config.chainId,
        r.keystore,
        r.n,
      );
      if ((await accountId(r.slot, secret)) === r.accountId) missing.push(r);
    }
    return missing.sort((x, y) => (x.n < y.n ? -1 : x.n > y.n ? 1 : 0));
  }

  /** Registers again, each at its own slot and number, every account a reorganisation took off the chain, and account
   *  `wanted` also when no receipt of it was seen. One whose slot another account took meanwhile cannot come back and is
   *  forgotten, which frees its number. */
  async #registerDisplaced(wanted?: bigint): Promise<{
    readonly back: readonly RegisteredAccount[];
    readonly taken: readonly SentRegistration[];
  }> {
    const back: RegisteredAccount[] = [];
    const taken: SentRegistration[] = [];
    for (;;) {
      const again = await this.#retrying("registerAccount", async () => {
        const state = await this.#fresh("registerAccount");
        for (const r of await this.#missingRegistrations(state)) {
          if (!r.landed && r.accountId !== wanted) continue;
          if (state.keystoreTree.leaf(r.slot) !== 0n) {
            this.#deps.log(
              `  keystore slot ${r.slot} went to another account while registration ${r.n} was off the chain`,
            );
            await this.#registrations.drop(r);
            taken.push(r);
            continue;
          }
          await this.#assertNotOnItsWay(state, r);
          this.#deps.log(
            `  registration ${r.n} at slot ${r.slot} is off the chain; registering it again`,
          );
          return this.#register(state, r.slot, r.n);
        }
        return null;
      });
      if (again === null) return { back, taken };
      back.push(again);
    }
  }

  /**
   * Waits until the registration of account `id` is as deep as `accountDepth` asks, so its addresses may be given out and
   * paid; refused at once when its live key is not this wallet's. When a reorganisation takes the registration off the
   * chain meanwhile, it is sent again at the same slot and number, which gives the same account.
   */
  async settleAccount(id: bigint): Promise<void> {
    const deadline = Date.now() + SETTLE_TIMEOUT_MS;
    for (;;) {
      const { taken } = await this.#alone("registerAccount", "wallet", () =>
        this.#registerDisplaced(id),
      );
      const lost = taken.find((r) => r.accountId === id);
      if (lost !== undefined)
        throw new ClientError(
          "CHAIN_STATE",
          `keystore slot ${lost.slot} went to another account after a reorganisation, so account 0x${id.toString(16)} cannot be registered again; it was never settled, so register another`,
          { accountId: id.toString(), slot: lost.slot.toString() },
        );
      const state = await this.sync();
      await this.#markLanded(state);
      const account = state.restored.keystoreAccounts.find(
        (a) => a.leaf.accountId === id,
      );
      if (account === undefined)
        throw new ClientError(
          "NOTE_SELECTION",
          `keystore account 0x${id.toString(16)} is not one this wallet registered`,
          { accountId: id.toString() },
        );
      await this.#assertLiveKeyIsOurs(state, id);
      if (await this.#isSettled(state, account)) return;
      this.#deps.log(
        `  waiting for the registration at slot ${account.slot} to settle`,
      );
      while ((await this.settledBlock()) < state.block) {
        if (Date.now() >= deadline)
          throw new ClientError(
            "CHAIN_STATE",
            `the registration of keystore account 0x${id.toString(16)} did not settle within ${SETTLE_TIMEOUT_MS} ms; run settleAccount again`,
            { accountId: id.toString() },
          );
        await pause(this.#deps.receiptPollMs);
      }
    }
  }

  /**
   * Registers a keystore account on the keystore the pool's spends read now, at a free slot (random unless named), under
   * the wallet's next registration number there (or `n`, to register an account of a known slot and number by hand).
   * Accounts a reorganisation displaced are registered again first, and an earlier attempt that never landed is taken
   * up at its slot and number. One that landed without an answer is reported once as `EARLIER_LANDED` in place of paying
   * for another. `settleAccount` then waits until the account may be paid.
   */
  async registerAccount(slot?: bigint, n?: bigint): Promise<RegisteredAccount> {
    if (this.#deps.prover.keystoreRegister === undefined)
      throw new ClientError(
        "CONFIG",
        "this wallet's prover has no keystore registration circuit; register the account with the command-line client",
      );
    return this.#alone("registerAccount", "wallet", async () => {
      const { back } = await this.#registerDisplaced();
      const same = back.find((r) => r.slot === slot && (n ?? r.n) === r.n);
      if (same !== undefined) return same;
      return this.#retrying("registerAccount", async () => {
        const state = await this.#fresh("registerAccount");
        const tree = state.keystoreTree;
        const [unseen] = await this.#markLanded(state);
        if (unseen !== undefined)
          throw new ClientError(
            "EARLIER_LANDED",
            `keystore register: account 0x${unseen.accountId.toString(16)} is registered at slot ${unseen.slot} by an earlier attempt that got no answer; run settleAccount for it, or register again for a further account`,
            {
              accountId: unseen.accountId.toString(),
              slot: unseen.slot.toString(),
            },
          );
        for (const r of await this.#missingRegistrations(state)) {
          if (r.landed) continue;
          if (
            tree.leaf(r.slot) === 0n &&
            (slot ?? r.slot) === r.slot &&
            (n ?? r.n) === r.n
          ) {
            await this.#assertNotOnItsWay(state, r);
            return this.#register(state, r.slot, r.n);
          }
          await this.#registrations.drop(r);
        }
        let at = slot ?? randomSlot();
        if (slot === undefined) while (tree.leaf(at) !== 0n) at = randomSlot();
        return this.#register(state, at, n);
      });
    });
  }

  /** Refuses to send registration `r` again while the transaction that carried it is in no block yet: both would land,
   *  and the second would revert at the sender's cost. One the node no longer knows, or that reverted, is sent again. */
  async #assertNotOnItsWay(
    state: ClientState,
    r: SentRegistration,
  ): Promise<void> {
    if (r.txHash === null) return;
    const txHash = r.txHash;
    const own = this.#own();
    const receipt = await this.#ownAnswer(
      own.node.getTransactionReceipt(txHash),
      "the receipt of the earlier registration",
    );
    if (receipt !== null) {
      if (receipt.status !== 1 || receipt.blockNumber <= state.block) return;
      throw new ClientError(
        "RACE",
        `keystore register: transaction ${txHash} landed in block ${receipt.blockNumber}, after the state read at block ${state.block}`,
        { txHash },
      );
    }
    const known = await this.#ownAnswer(
      own.node.getTransaction(txHash),
      "the earlier registration",
    );
    if (known === null) return;
    throw new ClientError(
      "UNCONFIRMED",
      `keystore register: transaction ${txHash}, which registers slot ${r.slot}, is not in a block yet; wait for it, then try again. No second one was sent`,
      { txHash, slot: r.slot.toString() },
    );
  }

  async #register(
    state: ClientState,
    slot: bigint,
    number?: bigint,
  ): Promise<RegisteredAccount> {
    const { prover } = this.#deps;
    const keystore = state.spendKeystore;
    if (prover.keystoreRegister === undefined)
      throw new ClientError(
        "CONFIG",
        "this wallet's prover has no keystore registration circuit; register the account with the command-line client",
      );
    const proveRegistration = prover.keystoreRegister.bind(prover);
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
    const own = state.restored.keystoreAccounts.find(
      (a) => a.heldIn === keystore && a.slot === slot,
    );
    if (own !== undefined)
      throw new ClientError(
        "EARLIER_LANDED",
        `keystore register: slot ${slot} on ${keystore} already holds this wallet's account 0x${own.leaf.accountId.toString(16)}; do not register it again`,
        { accountId: own.leaf.accountId.toString(), slot: slot.toString() },
      );
    if (tree.leaf(slot) !== 0n)
      throw new ClientError(
        "NOTE_SELECTION",
        `keystore slot ${slot} on ${keystore} is taken; name another slot or omit it`,
        { slot: slot.toString(), keystore },
      );
    const highest = state.restored.keystoreAccounts
      .filter((a) => a.keystore === keystore)
      .reduce<bigint | null>((h, a) => (h === null || a.n > h ? a.n : h), null);
    const n = number ?? (highest === null ? 0n : highest + 1n);
    const { chainId } = this.#deps.config;
    const { leaf } = await registerKeystoreAccount(
      this.#spending,
      { chainId, keystore, n, slot },
      highest,
    );
    const witness: RegistrationWitness = {
      slot,
      path: tree.path(slot),
      accSecret: await this.#spending.keystoreSecret(chainId, keystore, n),
      spendKey: this.#spending.fullViewingKey.AK,
    };
    const words = await registrationStatement(witness, leaf);
    const sending = { keystore, slot, n, accountId: leaf.accountId };
    // Before the prover is asked: one on another machine can send what it proves.
    await this.#registrations.put({ ...sending, landed: false, txHash: null });
    const proof = await this.#prove(
      state,
      "keystore register",
      witness,
      words,
      () => proveRegistration(witness),
    );
    let sent: SentTransaction;
    try {
      sent = await this.#send(
        keystore,
        KEYSTORE_INTERFACE.encodeFunctionData("register", [
          hexlify(proof.proof),
          proof.publicInputs,
        ]),
        "keystore register",
      );
    } catch (err) {
      if (err instanceof ClientError && err.code === "DECLINED") throw err;
      const txHash =
        err instanceof ClientError ? (err.context.txHash ?? null) : null;
      if (txHash !== null)
        await this.#registrations.put({ ...sending, landed: false, txHash });
      let after: ClientState;
      try {
        after = await this.sync(undefined, true);
      } catch {
        // The first failure says more than a chain that cannot be read after it.
        throw err;
      }
      const why = err instanceof Error ? err.message : String(err);
      if (
        after.restored.keystoreAccounts.some(
          (a) => a.leaf.accountId === leaf.accountId,
        )
      ) {
        await this.#registrations.put({ ...sending, landed: true, txHash });
        throw new ClientError(
          "EARLIER_LANDED",
          `keystore register: account 0x${leaf.accountId.toString(16)} is registered at slot ${slot}, though its transaction came back with an error; do not register it again, run settleAccount for it (${why})`,
          { accountId: leaf.accountId.toString(), slot: slot.toString() },
          err,
        );
      }
      const now = after.keystoreTree.root();
      if (after.spendKeystore !== keystore || now === tree.root()) throw err;
      throw new ClientError(
        "RACE",
        `keystore ${keystore} moved from the root the registration proved against (now 0x${now.toString(16)}): ${why}`,
        { keystore },
        err,
      );
    }
    await this.#registrations.put({
      ...sending,
      landed: true,
      txHash: sent.txHash,
    });
    return {
      action: "register",
      ...sent,
      payout: null,
      ...sending,
      nullifiers: [],
      minted: [],
    };
  }

  /** Marks as landed every registration this wallet sent without seeing it land that the chain holds at `state`, and
   *  returns them. */
  async #markLanded(state: ClientState): Promise<SentRegistration[]> {
    const held = new Set(
      state.restored.keystoreAccounts.map((a) => a.leaf.accountId),
    );
    const unseen = (await this.#registrations.all()).filter(
      (r) => !r.landed && held.has(r.accountId),
    );
    for (const r of unseen)
      await this.#registrations.put({ ...r, landed: true });
    return unseen;
  }
}
