/**
 * A wallet client that holds no state of its own: every action reads the pool's history from its logs, restores the
 * wallet from the seed against it (no PSS, no saved state), assembles the action with the wallet package, proves it
 * with the prover and lands it through the direct submitter. A wiped device is therefore the same client: the seed and
 * the chain give back every note, address, deposit lane and keystore account, in every keystore the pool trusted. The
 * one thing it writes down is the slot and number of each keystore registration it sends (`RegistrationLog`), which a
 * chain that dropped the registration no longer shows.
 *
 * One session keeps one payment-attempt log in memory, opened at the session's first restore: a transfer spends a
 * note created during the session, so no retry of an attempt from before the restore can repeat its stream.
 */
import {
  Contract,
  getAddress,
  hexlify,
  type Provider,
  type Signer,
  toBeHex,
  ZeroAddress,
  ZeroHash,
} from "ethers";
import { checkpointGasHeadroom } from "@hisoka/adaptors";
import { Fr } from "@hisoka/wallets";
import {
  addressGenerationKey,
  type AddressGenerationKey,
  incomingViewingKey,
  InMemoryPaymentAttempts,
  type IssuedAddress,
  type PaymentAddress,
  PaymentAttemptLog,
  registerKeystoreAccount,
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
  InMemoryDepositCounters,
  issueAddress,
  KEYSTORE_EVENTS,
  KEYSTORE_OP_REGISTER,
  keystoreTreeOf,
  laneAfterSeedRestore,
  type LogSource,
  noteTreeFromHistory,
  type PoolHistory,
  readPoolHistory,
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
  assertWitnessDelegable,
  type BoundContextWords,
  DelegationError,
  depositStatement,
  type DepositWitness,
  joinStatement,
  type JoinWitness,
  type KeystoreView,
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
import { DARK_POOL_INTERFACE } from "../abi.js";
import { DirectSubmitter, refusedBeforeSigning } from "../submit/direct.js";
import { type PoolStatement, preparePoolCall } from "../submit/poolCall.js";
import type { RuntimeStore } from "../store/runtimeStore.js";
import {
  type AccountDepth,
  defaultAccountDepth,
  GAS_MARGIN_DIVISOR,
  GAS_MARGIN_FIXED,
  type PoolConfig,
  RACE_ATTEMPTS,
  SETTLE_TIMEOUT_MS,
} from "./config.js";
import { ClientError } from "./errors.js";
import { assertProved, type ProvedStatement } from "./proved.js";
import {
  RegistrationLog,
  type SentRegistration,
  SessionStore,
} from "./registrations.js";

const KEYSTORE_ABI = [
  "function currentRoot() view returns (bytes32)",
  "function rootWindow() view returns (uint256)",
  "function register(bytes proof, bytes32[] publicInputs)",
];
const POOL_EXIT_ABI = [
  "function exitState() view returns (uint256 hardPausedUntil, uint256 nextHardPauseAt, uint256 pauseEpoch, uint256 kernelSunsetAt, bool kernelFrozen, uint256 closureEndsAt, uint256 suspendedExits)",
];
const ERC20_ABI = [
  "function allowance(address owner, address spender) view returns (uint256)",
  "function approve(address spender, uint256 value) returns (bool)",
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
  keystoreRegister(witness: RegistrationWitness): Promise<ProvedStatement>;
}

/** What a wallet accepts when it hands witnesses to a prover it does not run. */
export interface DelegationTerms {
  /** How long after the synced block an action may still land; at most the keystore's root window. */
  readonly actionLifetimeSeconds: bigint;
  /** Lets out witnesses that carry an account's `acc_secret` (its spends and its registration). */
  readonly revealAccountSecret: boolean;
}

/** A provider that also passes raw JSON-RPC requests through (the direct submitter's simulation). */
export type ClientProvider = Provider & {
  send(method: string, params: unknown[]): Promise<unknown>;
};

export interface ClientDeps {
  /** Reads: logs, views, receipts. */
  readonly provider: ClientProvider;
  /** Signs and sends every transaction; on a local chain an unlocked node account. */
  readonly signer: Signer;
  readonly config: PoolConfig;
  readonly seed: SeedRoot;
  readonly prover: ClientProver;
  /** Required for a prover that does not run on this device. */
  readonly delegation?: DelegationTerms;
  /** Keeps the registrations the wallet sent across sessions; this session's memory when omitted. */
  readonly store?: RuntimeStore;
  /** How deep a registration must be before its account is paid; `defaultAccountDepth` of the chain when omitted. */
  readonly accountDepth?: AccountDepth;
  /** The widest block range one log read asks for. */
  readonly logSpan: number;
  readonly receiptPollMs: number;
  readonly receiptTimeoutMs: number;
  /** Progress lines; never a secret. */
  readonly log: (line: string) => void;
}

/** The wallet as the chain shows it at one block. */
export interface ClientState {
  readonly block: number;
  /** The unix time of `block`. */
  readonly time: bigint;
  readonly history: PoolHistory;
  readonly restored: RestoredAccount;
  /** The keystore the pool's spends read at `block`. */
  readonly spendKeystore: string;
  readonly keystoreTree: KeystoreTree;
  /** The keystore the pool's spends read outside a failover, and again when one ends: the last it adopted, else the
   *  one it was initialised with. */
  readonly baseKeystore: string;
  /** While the pool reads a failover keystore: the unix time it reads the base keystore again. */
  readonly failoverUntil: bigint | null;
  /** The block of every keystore registration the history holds, by `registrationKey`. */
  readonly registrationBlocks: ReadonlyMap<string, RegistrationBlock>;
}

export interface RegistrationBlock {
  readonly number: number;
  readonly hash: string;
}

/** A note the action minted for this wallet, as the assembly built it (not as a restore read it back). */
export interface MintedForWallet {
  readonly leaf: bigint;
  readonly value: bigint;
  readonly assetId: bigint;
}

export interface LandedAction {
  readonly action: PoolStatement | "register";
  readonly txHash: string;
  readonly blockNumber: number;
  readonly gasUsed: bigint;
  readonly nullifiers: readonly bigint[];
  readonly minted: readonly MintedForWallet[];
}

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

/** Head reads, one receipt poll apart, a sync waits for the node to reach this session's last landed block. */
const HEAD_READS = 30;

const randomSlot = (): bigint => {
  const bytes = new Uint8Array(4);
  globalThis.crypto.getRandomValues(bytes);
  const word = bytes.reduce((acc, b) => (acc << 8n) | BigInt(b), 0n);
  return word % (1n << BigInt(KS_DEPTH));
};

/** The node's own words for a failed call or transaction, without ethers' request dump. */
const nodeReason = (cause: unknown): string => {
  if (!(cause instanceof Error)) return String(cause);
  const short = (cause as Error & { shortMessage?: unknown }).shortMessage;
  return typeof short === "string" ? short : cause.message;
};

/** Whether the account's key is this wallet's now and at the next hour boundary, where its next spend may already
 *  prove under a scheduled key. */
const liveKeyIsOurs = (a: RestoredKeystoreAccount, time: bigint): boolean =>
  signingKeyAt(a.leaf, gridCeil(time)) === "scheduled"
    ? a.seedKey.scheduled === true
    : a.seedKey.stored;

const LEAF_WRITTEN = KEYSTORE_EVENTS.getEvent("LeafWritten");

const registrationKey = (keystore: string, slot: bigint): string =>
  `${getAddress(keystore)}:${slot}`;

/** `provider`'s logs, with the block of each keystore registration among them noted in `blocks`. */
const notingRegistrations = (
  provider: Provider,
  blocks: Map<string, RegistrationBlock>,
): LogSource => ({
  getLogs: async (filter) => {
    const logs = await provider.getLogs(filter);
    for (const log of logs) {
      if (log.topics[0] !== LEAF_WRITTEN?.topicHash) continue;
      const event = KEYSTORE_EVENTS.parseLog(log);
      if (event !== null && Number(event.args.op) === KEYSTORE_OP_REGISTER)
        blocks.set(registrationKey(log.address, BigInt(event.args.slot)), {
          number: log.blockNumber,
          hash: log.blockHash,
        });
    }
    return logs;
  },
});

const isoTime = (unix: bigint): string =>
  new Date(Number(unix) * 1000).toISOString();

export class HowlClient {
  readonly #deps: ClientDeps;
  readonly #spending: SpendingKey;
  readonly #gen: AddressGenerationKey;
  readonly #submitter: DirectSubmitter;
  readonly #from: string;
  readonly #registrations: RegistrationLog;
  readonly #accountDepth: AccountDepth;
  #attempts: PaymentAttemptLog | null = null;
  /** The highest block an action of this session landed in: a sync reads at least to it. */
  #landedThrough = 0;

  private constructor(
    deps: ClientDeps,
    spending: SpendingKey,
    gen: AddressGenerationKey,
    from: string,
  ) {
    this.#deps = deps;
    this.#spending = spending;
    this.#gen = gen;
    this.#from = from;
    this.#registrations = new RegistrationLog(
      deps.store ?? new SessionStore(),
      deps.config,
    );
    this.#accountDepth =
      deps.accountDepth ?? defaultAccountDepth(deps.config.chainId);
    this.#submitter = new DirectSubmitter({
      rpc: (method, params) => deps.provider.send(method, [...params]),
      from,
      sendTransaction: async (call) =>
        (
          await deps.signer.sendTransaction({
            to: call.to,
            data: call.data,
            ...(call.gas === undefined ? {} : { gasLimit: call.gas }),
          })
        ).hash,
      sender: "wallet",
      pollIntervalMs: deps.receiptPollMs,
      receiptTimeoutMs: deps.receiptTimeoutMs,
    });
  }

  /** Opens a session for account 0 of `deps.seed`, refusing a provider on another chain than the config's and a prover
   *  on another machine without delegation terms. */
  static async open(deps: ClientDeps): Promise<HowlClient> {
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
    const network = await deps.provider.getNetwork();
    if (network.chainId !== deps.config.chainId)
      throw new ClientError(
        "CONFIG",
        `the RPC serves chain ${network.chainId}, the pool config names chain ${deps.config.chainId}`,
        {
          rpcChainId: network.chainId.toString(),
          configChainId: deps.config.chainId.toString(),
        },
      );
    const spending = await deps.seed.account(0n, null);
    const gen = addressGenerationKey(
      await incomingViewingKey(spending.fullViewingKey),
    );
    return new HowlClient(
      deps,
      spending,
      gen,
      getAddress(await deps.signer.getAddress()),
    );
  }

  get sender(): string {
    return this.#from;
  }

  #pool(): Contract {
    return new Contract(
      this.#deps.config.pool,
      DARK_POOL_INTERFACE,
      this.#deps.provider,
    );
  }

  #keystore(address: string): Contract {
    return new Contract(address, KEYSTORE_ABI, this.#deps.provider);
  }

  /** The chain head read straight from the node (a provider's cached block number can trail a receipt it just
   *  returned), waiting while it trails `floor`. */
  async #headAtLeast(floor: number): Promise<number> {
    for (let read = 0; read < HEAD_READS; read++) {
      const head = Number(
        BigInt(
          (await this.#deps.provider.send("eth_blockNumber", [])) as string,
        ),
      );
      if (head >= floor) return head;
      await new Promise((resolve) =>
        setTimeout(resolve, this.#deps.receiptPollMs),
      );
    }
    throw new ClientError(
      "CHAIN_STATE",
      `the node's head stays below block ${floor}, where this session's last action landed; check the RPC serves one chain`,
      { block: floor.toString() },
    );
  }

  /** Reads the history to the latest block and restores the wallet from the seed against it. */
  async sync(): Promise<ClientState> {
    const { config, provider, logSpan } = this.#deps;
    const block = await this.#headAtLeast(this.#landedThrough);
    const head = await provider.getBlock(block);
    if (head === null)
      throw new ClientError(
        "CHAIN_STATE",
        `the RPC returned no block ${block}, its own head`,
        { block: block.toString() },
      );
    const rootAt = async (keystore: string): Promise<bigint> =>
      BigInt(
        await this.#keystore(keystore).getFunction("currentRoot")({
          blockTag: block,
        }),
      );
    const registrationBlocks = new Map<string, RegistrationBlock>();
    const source = notingRegistrations(provider, registrationBlocks);
    const history = await readPoolHistory(source, {
      chainId: config.chainId,
      pool: config.pool,
      keystore: config.keystore,
      fromBlock: config.startBlock,
      keystoreFromBlock: config.startBlock,
      toBlock: block,
      keystoreRoot: await rootAt(config.keystore),
      maxBlockSpan: logSpan,
      failoverKeystoreRoot: rootAt,
    });
    const restored = await restoreAccount(this.#spending, history);
    this.#attempts ??= new PaymentAttemptLog(new InMemoryPaymentAttempts(), {
      lostThroughLeaf: restored.throughLeaf,
    });
    const [spendKeystore] = (await this.#pool().getFunction("spendContext")({
      blockTag: block,
    })) as [string];
    const keystoreTree = await keystoreTreeOf(history, spendKeystore);
    const reads = getAddress(spendKeystore);
    const base = baseKeystore(history);
    let failoverUntil: bigint | null = null;
    if (reads !== base) {
      const exit = new Contract(config.pool, POOL_EXIT_ABI, provider);
      const state = (await exit.getFunction("exitState")({
        blockTag: block,
      })) as { closureEndsAt: bigint };
      failoverUntil = state.closureEndsAt;
    }
    return {
      block,
      time: BigInt(head.timestamp),
      history,
      restored,
      spendKeystore: reads,
      keystoreTree,
      baseKeystore: base,
      failoverUntil,
      registrationBlocks,
    };
  }

  /** The notes the wallet holds unspent at `state`, oldest first. */
  static unspent(state: ClientState): RestoredNote[] {
    return state.restored.notes.filter((n) => n.spentIn === null);
  }

  /** The wallet's next unused address, in its key form or in the form of a keystore account it holds whose live key is
   *  this wallet's and whose registration is settled. */
  async nextAddress(
    state: ClientState,
    accountId?: bigint,
  ): Promise<IssuedAddress> {
    if (accountId !== undefined) {
      await this.#assertSettled(state, accountId);
      this.#assertLiveKeyIsOurs(state, accountId);
    }
    const d = state.restored.nextAddress;
    return issueAddress(
      this.#gen,
      this.#spending.recovery(this.#deps.config.pool),
      this.#deps.config.chainId,
      d,
      d === 0n ? null : d - 1n,
      accountId === undefined ? undefined : { accountId },
    );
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

  async #latestCheckpoint(
    blockTag: number | "latest",
  ): Promise<{ readonly root: bigint; readonly leafCount: bigint }> {
    const [root, leafCount] = (await this.#pool().getFunction(
      "latestCheckpoint",
    )({ blockTag })) as [string, bigint];
    return { root: BigInt(root), leafCount };
  }

  /** Runs a spend of the notes at `leaves` like `#retrying`, each attempt on a state `#provableState` gives and all of
   *  them on the notes the first attempt found there. */
  async #spend<T>(
    what: string,
    leaves: readonly bigint[],
    spend: (state: ClientState) => Promise<T>,
  ): Promise<T> {
    const picked = new Map<bigint, bigint>();
    return this.#retrying(what, async () =>
      spend(await this.#provableState(leaves, picked)),
    );
  }

  /**
   * A synced state whose latest checkpoint covers the notes at `leaves`. A checkpoint is saved only when a note is newer
   * than the latest one; the sync after it reads every leaf that checkpoint covers, so leaves other users insert
   * before or after it change nothing.
   */
  async #provableState(
    leaves: readonly bigint[],
    picked: Map<bigint, bigint>,
  ): Promise<ClientState> {
    const state = await this.sync();
    this.#assertPicked(state, leaves, picked);
    const newest = leaves.reduce((h, i) => (i > h ? i : h), 0n);
    if ((await this.#latestCheckpoint(state.block)).leafCount > newest)
      return state;
    await this.#saveCheckpoint(state, newest);
    const after = await this.sync();
    this.#assertPicked(after, leaves, picked);
    return after;
  }

  /** Holds each of `leaves` to the note first seen there, which `picked` keeps by leaf index. */
  #assertPicked(
    state: ClientState,
    leaves: readonly bigint[],
    picked: Map<bigint, bigint>,
  ): void {
    for (const i of leaves) {
      const { leaf } = this.#note(state, i);
      if ((picked.get(i) ?? leaf) !== leaf)
        throw new ClientError(
          "NOTE_SELECTION",
          `leaf ${i} holds another note since a reorganisation; pick the note again`,
          { leafIndex: i.toString() },
        );
      picked.set(i, leaf);
    }
  }

  async #saveCheckpoint(state: ClientState, newest: bigint): Promise<void> {
    this.#deps.log(`  saving a checkpoint over leaf ${newest}`);
    const leafCount = state.restored.throughLeaf + 1n;
    try {
      await this.#send(
        this.#deps.config.pool,
        DARK_POOL_INTERFACE.encodeFunctionData("checkpoint"),
        "checkpoint",
        checkpointGasHeadroom(leafCount),
      );
    } catch (err) {
      if (refusedBeforeSigning(err)) throw err;
      if ((await this.#latestCheckpoint("latest")).leafCount > newest) return;
      const now = (await this.#pool().getFunction(
        "getNextLeafIndex",
      )()) as bigint;
      if (now === leafCount) throw err;
      throw new ClientError(
        "RACE",
        `the checkpoint failed while the tree went from ${leafCount} to ${now} leaves: ${err instanceof Error ? err.message : String(err)}`,
        { leafCount: now.toString() },
        err,
      );
    }
  }

  /** The words a spend of the notes at `leaves` proves against: the latest saved root at `state`, over the leaves it
   *  covers, and the keystore root of the same block with that block's time. */
  async #chainView(
    state: ClientState,
    ...leaves: bigint[]
  ): Promise<SpendChainView> {
    const pool = this.#pool();
    const tree = await noteTreeFromHistory(state.history);
    const { root, leafCount } = await this.#latestCheckpoint(state.block);
    const count = Number(leafCount);
    if (
      count > tree.nextLeafIndex ||
      (await tree.getRootAt(count)).toBigInt() !== root ||
      leaves.some((i) => i >= leafCount)
    )
      throw new ClientError(
        "RACE",
        `the pool's latest checkpoint (0x${root.toString(16)}, ${leafCount} leaves) does not cover the tree read at block ${state.block} (${tree.nextLeafIndex} leaves) up to the spent notes: the chain was reorganised meanwhile`,
        { leafCount: leafCount.toString() },
      );
    const paths = new Map<bigint, readonly bigint[]>();
    for (const i of leaves)
      paths.set(
        i,
        (await tree.getMerklePathAt(Number(i), count)).map((f) => f.toBigInt()),
      );
    const [savedAt] = (await pool.getFunction("rootStamp")(
      toBeHex(root, 32),
    )) as [bigint];
    const [, hookRoot] = (await pool.getFunction("spendContext")()) as [
      string,
      bigint,
    ];
    const ring = ComplianceKeyRing.from(state.history.complianceKeys);
    return {
      root,
      rootTime: savedAt,
      keystore: { root: state.keystoreTree.root(), currentAt: state.time },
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

  /** What an action built at `state` binds: no expiry when it is proven on this device, the delegation's lifetime
   *  otherwise. */
  #binding(state: ClientState): PoolBinding {
    const { config, prover, delegation } = this.#deps;
    return {
      chainId: config.chainId,
      pool: config.pool,
      submitter: ZeroAddress,
      expiry:
        prover.runsOn === "device" || delegation === undefined
          ? 0n
          : state.time + delegation.actionLifetimeSeconds,
    };
  }

  /** Hands a witness to the prover once it may leave for where that runs, and returns the proof once its statement is
   *  the wallet's own `words`. */
  async #prove(
    state: ClientState,
    action: string,
    leaving: Parameters<typeof assertWitnessDelegable>[0],
    words: readonly bigint[],
    prove: (prover: ClientProver) => Promise<ProvedStatement>,
  ): Promise<ProvedStatement> {
    const { prover, delegation } = this.#deps;
    if (prover.runsOn !== "device") {
      const window = (await this.#keystore(state.spendKeystore).getFunction(
        "rootWindow",
      )()) as bigint;
      try {
        assertWitnessDelegable(leaving, state.time, window, {
          revealAccountSecret: delegation?.revealAccountSecret === true,
        });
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
    return assertProved(action, await prove(prover), words);
  }

  async #send(
    to: string | Promise<string>,
    data: string,
    what: string,
    headroom = 0n,
  ): Promise<SentTransaction> {
    const target = await to;
    let gasLimit: bigint;
    try {
      const estimate = await this.#deps.provider.estimateGas({
        from: this.#from,
        to: target,
        data,
      });
      gasLimit =
        estimate + estimate / GAS_MARGIN_DIVISOR + GAS_MARGIN_FIXED + headroom;
    } catch (cause) {
      throw new ClientError(
        "SUBMISSION",
        `${what}: the node's gas estimate reverts, so nothing was sent (${nodeReason(cause)})`,
        { step: what, to: target },
        cause,
      );
    }
    let txHash: string | null = null;
    try {
      const tx = await this.#deps.signer.sendTransaction({
        to: target,
        data,
        gasLimit,
      });
      txHash = tx.hash;
      const receipt = await tx.wait();
      if (receipt === null || receipt.status !== 1)
        throw new Error(`receipt status ${String(receipt?.status)}`);
      this.#landedThrough = Math.max(this.#landedThrough, receipt.blockNumber);
      return {
        txHash: tx.hash,
        blockNumber: receipt.blockNumber,
        gasUsed: receipt.gasUsed,
      };
    } catch (cause) {
      throw new ClientError(
        "SUBMISSION",
        txHash === null
          ? `${what}: the transaction failed before the node returned its hash (${nodeReason(cause)})`
          : `${what}: transaction ${txHash} reverted on chain, and its gas is spent (${nodeReason(cause)})`,
        { step: what, ...(txHash === null ? {} : { txHash }) },
        cause,
      );
    }
  }

  /** Runs `action` again on a fresh sync when another user's transaction moved the state it was built on. */
  async #retrying<T>(what: string, action: () => Promise<T>): Promise<T> {
    for (let attempt = 1; ; attempt++) {
      try {
        return await action();
      } catch (err) {
        if (!(err instanceof ClientError) || err.code !== "RACE") throw err;
        if (attempt >= RACE_ATTEMPTS)
          throw new ClientError(
            "RACE",
            `${what}: other transactions moved the pool's state ${attempt} times in a row; run it again later (${err.message})`,
            { ...err.context, attempts: attempt.toString() },
            err,
          );
        this.#deps.log(
          `  ${what}: ${err.message}; building it again (attempt ${attempt + 1} of ${RACE_ATTEMPTS})`,
        );
      }
    }
  }

  async #land(
    statement: PoolStatement,
    proof: ProvedStatement,
    context: BoundContextWords,
    minted: readonly MintedForWallet[],
    nullifiers: readonly bigint[],
    intentHash?: string,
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
            intentHash: intentHash ?? ZeroHash,
          }
        : {
            statement,
            proof: hexlify(proof.proof),
            publicInputs: proof.publicInputs,
            context: ctx,
          },
    );
    const outcome = await this.#submitter.submit(prepared.call, {
      planId: `${statement}-${Date.now()}`,
      nullifiers: nullifiers.map((n) => new Fr(n)),
      commitments: prepared.commitments,
    });
    if (outcome.status !== "included")
      throw new ClientError(
        "SUBMISSION",
        `${statement}: ${outcome.status}${"detail" in outcome ? `: ${outcome.detail}` : ""}${"reason" in outcome ? `: ${outcome.reason}` : ""}`,
        { statement, status: outcome.status },
      );
    const receipt = await this.#deps.provider.getTransactionReceipt(
      outcome.txHash,
    );
    if (receipt === null)
      throw new ClientError(
        "CHAIN_STATE",
        `no receipt for the included ${statement} ${outcome.txHash}`,
        { txHash: outcome.txHash },
      );
    this.#landedThrough = Math.max(this.#landedThrough, outcome.blockNumber);
    return {
      action: statement,
      txHash: outcome.txHash,
      blockNumber: outcome.blockNumber,
      gasUsed: receipt.gasUsed,
      nullifiers,
      minted,
    };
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

  /** Deposits `value` of `token` to `to` (the wallet's next key address when omitted) on a fresh deposit lane, as a
   *  seed-only restore enrols one. When the allowance is short, it approves exactly `value` to the pool once the proof
   *  is the wallet's own. An account's address is paid only when this wallet holds its live key and its registration is
   *  settled. */
  async deposit(
    token: string,
    value: bigint,
    to?: IssuedAddress,
  ): Promise<LandedAction> {
    return this.#retrying("deposit", async () => {
      const state = await this.sync();
      const recipient = to ?? (await this.nextAddress(state));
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
        this.#assertLiveKeyIsOurs(state, account.accountId);
        await this.#assertSettled(state, account.accountId);
      }
      const lanes = state.restored.depositLanes;
      const lane = DepositLane.open(
        new InMemoryDepositCounters(),
        laneAfterSeedRestore(lanes),
        lanes.length === 0
          ? null
          : lanes.reduce((h, l) => (l.lane > h ? l.lane : h), 0n),
      );
      const reservation = await lane.reserve();
      const ring = ComplianceKeyRing.from(state.history.complianceKeys);
      const asset = assetId(
        BigInt(getAddress(token)),
        this.#deps.config.chainId,
      );
      const a = await assembleDeposit({
        spending: this.#spending,
        at: this.#binding(state),
        compliance: ring.current().key,
        to: recipient,
        keystore: this.#keystoreView(state),
        reservation,
        assetId: asset,
        value,
      });
      const proof = await this.#prove(
        state,
        "deposit",
        a,
        depositStatement(a),
        (p) => p.deposit(a.witness),
      );
      const erc20 = new Contract(
        getAddress(token),
        ERC20_ABI,
        this.#deps.provider,
      );
      const allowance = (await erc20.getFunction("allowance")(
        this.#from,
        this.#deps.config.pool,
      )) as bigint;
      if (allowance < value)
        await this.#send(
          erc20.getAddress(),
          erc20.interface.encodeFunctionData("approve", [
            this.#deps.config.pool,
            value,
          ]),
          "approve",
        );
      const landed = await this.#land(
        "deposit",
        proof,
        a.context,
        [{ leaf: a.output.output.leaf, value, assetId: asset }],
        [],
      );
      await lane.landed(reservation);
      return landed;
    });
  }

  /** Pays `value` from the note at `leafIndex` to `payee`; the change stays with the wallet. */
  async transfer(
    leafIndex: bigint,
    payee: PaymentAddress,
    value: bigint,
    memo: [bigint, bigint],
  ): Promise<LandedAction & { readonly payment: MintedForWallet }> {
    return this.#spend("transfer", [leafIndex], async (state) => {
      const input = this.#note(state, leafIndex);
      const view = await this.#chainView(state, leafIndex);
      const attempts = this.#attempts;
      if (attempts === null)
        throw new ClientError("CHAIN_STATE", "no restore opened this session");
      const a = await assembleTransfer({
        spending: this.#spending,
        at: this.#binding(state),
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
        "transfer",
        await this.#prove(
          state,
          "transfer",
          a,
          transferStatement(a, view.root),
          (p) => p.transfer(a.witness),
        ),
        a.context,
        [
          {
            leaf: a.change.output.leaf,
            value: input.note.value - value,
            assetId: asset,
          },
        ],
        a.nullifiers,
      );
      return { ...landed, payment };
    });
  }

  /** Splits the note at `leafIndex` into `first` and the rest, both the wallet's. */
  async split(leafIndex: bigint, first: bigint): Promise<LandedAction> {
    return this.#spend("split", [leafIndex], async (state) => {
      const input = this.#note(state, leafIndex);
      const view = await this.#chainView(state, leafIndex);
      const a = await assembleSplit({
        spending: this.#spending,
        at: this.#binding(state),
        view,
        keystore: this.#keystoreView(state),
        input,
        first,
      });
      const asset = input.note.assetId;
      return this.#land(
        "split",
        await this.#prove(
          state,
          "split",
          a,
          splitStatement(a, view.root),
          (p) => p.split(a.witness),
        ),
        a.context,
        [
          { leaf: a.outputs[0].output.leaf, value: first, assetId: asset },
          {
            leaf: a.outputs[1].output.leaf,
            value: input.note.value - first,
            assetId: asset,
          },
        ],
        a.nullifiers,
      );
    });
  }

  /** Joins two notes of one address into one. */
  async join(first: bigint, second: bigint): Promise<LandedAction> {
    return this.#spend("join", [first, second], async (state) => {
      const x = this.#note(state, first);
      const y = this.#note(state, second);
      const view = await this.#chainView(state, first, second);
      const a = await assembleJoin({
        spending: this.#spending,
        at: this.#binding(state),
        view,
        keystore: this.#keystoreView(state),
        inputs: [x, y],
      });
      return this.#land(
        "join",
        await this.#prove(state, "join", a, joinStatement(a, view.root), (p) =>
          p.join(a.witness),
        ),
        a.context,
        [
          {
            leaf: a.output.output.leaf,
            value: x.note.value + y.note.value,
            assetId: x.note.assetId,
          },
        ],
        a.nullifiers,
      );
    });
  }

  /** Withdraws `value` of the note at `leafIndex` to `recipient` (an account without code: no withdraw intent). */
  async withdraw(
    leafIndex: bigint,
    value: bigint,
    recipient: string,
  ): Promise<LandedAction> {
    return this.#spend("withdraw", [leafIndex], async (state) => {
      const input = this.#note(state, leafIndex);
      const view = await this.#chainView(state, leafIndex);
      const a = await assembleWithdraw({
        spending: this.#spending,
        at: this.#binding(state),
        view,
        keystore: this.#keystoreView(state),
        input,
        value,
        recipient,
        intentHash: ZeroHash,
      });
      return this.#land(
        "withdraw",
        await this.#prove(
          state,
          "withdraw",
          a,
          withdrawStatement(a, view.root),
          (p) => p.withdraw(a.witness),
        ),
        a.context,
        [
          {
            leaf: a.change.output.leaf,
            value: input.note.value - value,
            assetId: input.note.assetId,
          },
        ],
        a.nullifiers,
        ZeroHash,
      );
    });
  }

  /** The block a registration must sit at or below before its account is paid: the node's finalized one, or
   *  `accountDepth` below the head. */
  async settledBlock(): Promise<number> {
    if (this.#accountDepth !== "finalized")
      return Math.max(0, (await this.#headAtLeast(0)) - this.#accountDepth);
    let block: { readonly number: number } | null = null;
    let cause: unknown;
    try {
      block = await this.#deps.provider.getBlock("finalized");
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

  /** Whether the registration of `account` sits at or below the settled block, in a block still on the chain. Reads
   *  block headers only, so a node that prunes old state answers it. */
  async #isSettled(
    state: ClientState,
    account: RestoredKeystoreAccount,
  ): Promise<boolean> {
    const at = state.registrationBlocks.get(
      registrationKey(account.keystore, account.slot),
    );
    if (at === undefined || at.number > (await this.settledBlock()))
      return false;
    return (await this.#deps.provider.getBlock(at.number))?.hash === at.hash;
  }

  /** Refuses account `id` unless its live key is this wallet's in the keystore the pool reads now and in the one it
   *  reads outside a failover, as far as they hold it: a note of any other account could not be spent from here. */
  #assertLiveKeyIsOurs(state: ClientState, id: bigint): void {
    const read = [...new Set([state.spendKeystore, state.baseKeystore])];
    const rows = state.restored.keystoreAccounts.filter(
      (a) => a.leaf.accountId === id && read.includes(a.heldIn),
    );
    if (rows.length > 0 && rows.every((a) => liveKeyIsOurs(a, state.time)))
      return;
    throw new ClientError(
      "NOTE_SELECTION",
      `the live key of keystore account 0x${id.toString(16)} is not this wallet's in what the pool reads (${read.join(", ")}); a payment to it could not be spent from here`,
      { accountId: id.toString() },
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
        const state = await this.sync();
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
      const { taken } = await this.#registerDisplaced(id);
      const lost = taken.find((r) => r.accountId === id);
      if (lost !== undefined)
        throw new ClientError(
          "CHAIN_STATE",
          `keystore slot ${lost.slot} went to another account after a reorganisation, so account 0x${id.toString(16)} cannot be registered again; it was never settled, so register another`,
          { accountId: id.toString(), slot: lost.slot.toString() },
        );
      const state = await this.sync();
      const account = state.restored.keystoreAccounts.find(
        (a) => a.leaf.accountId === id,
      );
      if (account === undefined)
        throw new ClientError(
          "NOTE_SELECTION",
          `keystore account 0x${id.toString(16)} is not one this wallet registered`,
          { accountId: id.toString() },
        );
      this.#assertLiveKeyIsOurs(state, id);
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
        await new Promise((resolve) =>
          setTimeout(resolve, this.#deps.receiptPollMs),
        );
      }
    }
  }

  /**
   * Registers a keystore account on the keystore the pool's spends read now, at a free slot (random unless named), under
   * the wallet's next registration number there (or `n`, to register an account of a known slot and number by hand).
   * Accounts a reorganisation displaced are registered again first, and an earlier attempt that never landed is taken
   * up at its slot and number. `settleAccount` then waits until the account may be paid.
   */
  async registerAccount(slot?: bigint, n?: bigint): Promise<RegisteredAccount> {
    const { back } = await this.#registerDisplaced();
    const same = back.find((r) => r.slot === slot && (n ?? r.n) === r.n);
    if (same !== undefined) return same;
    return this.#retrying("registerAccount", async () => {
      const state = await this.sync();
      const tree = state.keystoreTree;
      for (const r of await this.#missingRegistrations(state)) {
        if (r.landed) continue;
        if (
          tree.leaf(r.slot) === 0n &&
          (slot ?? r.slot) === r.slot &&
          (n ?? r.n) === r.n
        )
          return this.#register(state, r.slot, r.n);
        await this.#registrations.drop(r);
      }
      let at = slot ?? randomSlot();
      if (slot === undefined) while (tree.leaf(at) !== 0n) at = randomSlot();
      return this.#register(state, at, n);
    });
  }

  async #register(
    state: ClientState,
    slot: bigint,
    number?: bigint,
  ): Promise<RegisteredAccount> {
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
    const proof = await this.#prove(
      state,
      "keystore register",
      witness,
      words,
      (p) => p.keystoreRegister(witness),
    );
    const sending = { keystore, slot, n, accountId: leaf.accountId };
    await this.#registrations.put({ ...sending, landed: false });
    const ks = this.#keystore(keystore);
    let sent: SentTransaction;
    try {
      sent = await this.#send(
        ks.getAddress(),
        ks.interface.encodeFunctionData("register", [
          hexlify(proof.proof),
          proof.publicInputs,
        ]),
        "keystore register",
      );
    } catch (err) {
      if (refusedBeforeSigning(err)) throw err;
      const now = BigInt(await ks.getFunction("currentRoot")());
      if (now === tree.root()) throw err;
      if (now === words[2]) {
        await this.#registrations.put({ ...sending, landed: true });
        throw new ClientError(
          "SUBMISSION",
          `keystore register: account 0x${leaf.accountId.toString(16)} is registered at slot ${slot}, though its transaction came back with an error; run settleAccount for it (${err instanceof Error ? err.message : String(err)})`,
          { accountId: leaf.accountId.toString(), slot: slot.toString() },
          err,
        );
      }
      throw new ClientError(
        "RACE",
        `keystore ${keystore} moved from the root the registration proved against (now 0x${now.toString(16)}): ${err instanceof Error ? err.message : String(err)}`,
        { keystore },
        err,
      );
    }
    await this.#registrations.put({ ...sending, landed: true });
    return {
      action: "register",
      ...sent,
      ...sending,
      nullifiers: [],
      minted: [],
    };
  }
}
