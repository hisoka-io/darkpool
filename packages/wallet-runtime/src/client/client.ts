/**
 * A wallet client that holds no state of its own: every action reads the pool's history from its logs, restores the
 * wallet from the seed against it (no PSS, no saved state), assembles the action with the wallet package, proves it
 * with the prover and lands it through the direct submitter. A wiped device is therefore the same client: the seed and
 * the chain give back every note, address, deposit lane and keystore account, in every keystore the pool trusted.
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
  ZeroAddress,
  ZeroHash,
} from "ethers";
import { Fr } from "@aztec/foundation/fields";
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
import { KS_DEPTH, type KeystoreTree } from "@hisoka/wallets/keystore";
import { assetId } from "@hisoka/wallets/note";
import {
  baseKeystore,
  ComplianceKeyRing,
  DepositLane,
  InMemoryDepositCounters,
  issueAddress,
  keystoreTreeOf,
  laneAfterSeedRestore,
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
import { DirectSubmitter } from "../submit/direct.js";
import { type PoolStatement, preparePoolCall } from "../submit/poolCall.js";
import { type PoolConfig, RACE_ATTEMPTS } from "./config.js";
import { ClientError } from "./errors.js";

const KEYSTORE_ABI = [
  "function currentRoot() view returns (bytes32)",
  "function register(bytes proof, bytes32[] publicInputs)",
];
const POOL_EXIT_ABI = [
  "function exitState() view returns (uint256 hardPausedUntil, uint256 nextHardPauseAt, uint256 pauseEpoch, uint256 kernelSunsetAt, bool kernelFrozen, uint256 closureEndsAt, uint256 suspendedExits)",
];
const ERC20_ABI = [
  "function allowance(address owner, address spender) view returns (uint256)",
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

export interface ClientDeps {
  /** Reads: logs, views, receipts. */
  readonly provider: ClientProvider;
  /** Signs and sends every transaction; on a local chain an unlocked node account. */
  readonly signer: Signer;
  readonly config: PoolConfig;
  readonly seed: SeedRoot;
  readonly prover: ClientProver;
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

const isoTime = (unix: bigint): string =>
  new Date(Number(unix) * 1000).toISOString();

export class HowlClient {
  readonly #deps: ClientDeps;
  readonly #spending: SpendingKey;
  readonly #gen: AddressGenerationKey;
  readonly #at: PoolBinding;
  readonly #submitter: DirectSubmitter;
  readonly #from: string;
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
    this.#at = {
      chainId: deps.config.chainId,
      pool: deps.config.pool,
      submitter: ZeroAddress,
      expiry: 0n,
    };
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

  /** Opens a session for account 0 of `deps.seed`, refusing a provider on another chain than the config's. */
  static async open(deps: ClientDeps): Promise<HowlClient> {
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
    const rootAt = async (keystore: string): Promise<bigint> =>
      BigInt(
        await this.#keystore(keystore).getFunction("currentRoot")({
          blockTag: block,
        }),
      );
    const history = await readPoolHistory(provider, {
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
      history,
      restored,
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

  /** The wallet's next unused address, in its key form or in the form of a keystore account it holds. */
  async nextAddress(
    state: ClientState,
    accountId?: bigint,
  ): Promise<IssuedAddress> {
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

  /** The words a spend proves against. Saves a checkpoint first when the pool's latest one is behind its tree. */
  async #chainView(state: ClientState): Promise<SpendChainView> {
    const pool = this.#pool();
    const tree = await noteTreeFromHistory(state.history);
    const treeRoot = tree.getRoot().toBigInt();
    const latest = async (blockTag: number | "latest") =>
      (await pool.getFunction("latestCheckpoint")({ blockTag })) as [
        string,
        bigint,
        bigint,
      ];
    let [root, leafCount] = await latest(state.block);
    if (BigInt(root) !== treeRoot) {
      this.#deps.log("  saving a checkpoint over the newest leaves");
      await this.#send(
        pool.getAddress(),
        DARK_POOL_INTERFACE.encodeFunctionData("checkpoint"),
        "checkpoint",
      );
      [root, leafCount] = await latest("latest");
    }
    if (BigInt(root) !== treeRoot || leafCount !== BigInt(tree.nextLeafIndex))
      throw new ClientError(
        "RACE",
        `the pool's latest checkpoint (${root}, ${leafCount} leaves) is not the tree read at block ${state.block} (0x${treeRoot.toString(16)}, ${tree.nextLeafIndex} leaves): other transactions landed meanwhile`,
        { checkpointRoot: root, leafCount: leafCount.toString() },
      );
    const [savedAt] = (await pool.getFunction("rootStamp")(root)) as [bigint];
    const head = await this.#deps.provider.getBlock("latest");
    if (head === null)
      throw new ClientError("CHAIN_STATE", "the RPC returned no latest block");
    const ksRoot = BigInt(
      await this.#keystore(state.spendKeystore).getFunction("currentRoot")(),
    );
    if (ksRoot !== state.keystoreTree.root())
      throw new ClientError(
        "RACE",
        `keystore ${state.spendKeystore} moved since block ${state.block} (root 0x${ksRoot.toString(16)})`,
        { keystore: state.spendKeystore },
      );
    const [, hookRoot] = (await pool.getFunction("spendContext")()) as [
      string,
      bigint,
    ];
    const ring = ComplianceKeyRing.from(state.history.complianceKeys);
    return {
      root: BigInt(root),
      rootTime: savedAt,
      keystore: { root: ksRoot, currentAt: BigInt(head.timestamp) },
      hookRoot,
      compliance: ring.current().key,
      ring,
      path: (i) => tree.getMerklePath(Number(i)).map((f) => f.toBigInt()),
    };
  }

  async #send(
    to: string | Promise<string>,
    data: string,
    what: string,
  ): Promise<SentTransaction> {
    const target = await to;
    let gasLimit: bigint;
    try {
      gasLimit = await this.#deps.provider.estimateGas({
        from: this.#from,
        to: target,
        data,
      });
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

  /** Approves exactly `value` of `token` to the pool when the allowance is short, then deposits it to `to` (the
   *  wallet's next key address when omitted) on a fresh deposit lane, as a seed-only restore enrols one. */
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
      const lanes = state.restored.depositLanes;
      const lane = DepositLane.open(
        new InMemoryDepositCounters(),
        laneAfterSeedRestore(lanes),
        lanes.length === 0
          ? null
          : lanes.reduce((h, l) => (l.lane > h ? l.lane : h), 0n),
      );
      const reservation = await lane.reserve();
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
      const ring = ComplianceKeyRing.from(state.history.complianceKeys);
      const asset = assetId(
        BigInt(getAddress(token)),
        this.#deps.config.chainId,
      );
      const a = await assembleDeposit({
        spending: this.#spending,
        at: this.#at,
        compliance: ring.current().key,
        to: recipient,
        keystore: this.#keystoreView(state),
        reservation,
        assetId: asset,
        value,
      });
      const landed = await this.#land(
        "deposit",
        await this.#deps.prover.deposit(a.witness),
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
    return this.#retrying("transfer", async () => {
      const state = await this.sync();
      const input = this.#note(state, leafIndex);
      const attempts = this.#attempts;
      if (attempts === null)
        throw new ClientError("CHAIN_STATE", "no restore opened this session");
      const a = await assembleTransfer({
        spending: this.#spending,
        at: this.#at,
        view: await this.#chainView(state),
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
        await this.#deps.prover.transfer(a.witness),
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
    return this.#retrying("split", async () => {
      const state = await this.sync();
      const input = this.#note(state, leafIndex);
      const a = await assembleSplit({
        spending: this.#spending,
        at: this.#at,
        view: await this.#chainView(state),
        keystore: this.#keystoreView(state),
        input,
        first,
      });
      const asset = input.note.assetId;
      return this.#land(
        "split",
        await this.#deps.prover.split(a.witness),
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
    return this.#retrying("join", async () => {
      const state = await this.sync();
      const x = this.#note(state, first);
      const y = this.#note(state, second);
      const a = await assembleJoin({
        spending: this.#spending,
        at: this.#at,
        view: await this.#chainView(state),
        keystore: this.#keystoreView(state),
        inputs: [x, y],
      });
      return this.#land(
        "join",
        await this.#deps.prover.join(a.witness),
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
    return this.#retrying("withdraw", async () => {
      const state = await this.sync();
      const input = this.#note(state, leafIndex);
      const a = await assembleWithdraw({
        spending: this.#spending,
        at: this.#at,
        view: await this.#chainView(state),
        keystore: this.#keystoreView(state),
        input,
        value,
        recipient,
        intentHash: ZeroHash,
      });
      return this.#land(
        "withdraw",
        await this.#deps.prover.withdraw(a.witness),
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
    return this.#retrying("registerAccount", async () => {
      const state = await this.sync();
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
