/**
 * A pool that lives in memory, for the client's tests and the browser check: it answers the JSON-RPC calls the client
 * makes, takes its signed transactions, applies the pool's own checks (bound hash, submitter, expiry, root stamp,
 * nullifiers, caps, the outflow window) and logs the events DarkPool logs. It checks no proof; `simProver` returns
 * each circuit's public inputs computed from the witness. No Node module below here.
 */
import { Fr } from "@hisoka/wallets";
import {
  AbiCoder,
  getAddress,
  Interface,
  JsonRpcProvider,
  type JsonRpcPayload,
  type JsonRpcResult,
  keccak256,
  Network,
  toBeHex,
  Transaction,
  ZeroAddress,
} from "ethers";
import { genesisLeaf } from "@hisoka/wallets";
import { EMPTY_ROOT } from "@hisoka/wallets/keystore";
import {
  type AffinePoint,
  assetId,
  boundParamsHash,
  cekFor,
  dataHash,
  encryptWords,
  feeActionParams,
  feeIntentHash,
  fixedBase,
  type Note,
  noteLeaf,
  nullifier,
  paymentPlaintext,
  selfPlaintext,
  withdrawActionParams,
  wrapCek,
} from "@hisoka/wallets/note";
import {
  foldPath,
  noteTreeFromHistory,
  POOL_EVENTS,
  POOL_PASSIVE_EVENTS,
} from "@hisoka/wallets/state";
import type { SpendContextWitness, SpenderWitness } from "@hisoka/wallets/tx";
import { DARK_POOL_INTERFACE } from "../../abi.js";
import type { ClientProver } from "../../client/client.js";
import type { ProvedStatement } from "../../client/proved.js";

type Tree = Awaited<ReturnType<typeof noteTreeFromHistory>>;

const at = (n: number): string => getAddress(toBeHex(n, 20));
export const SIM_CHAIN_ID = 31_337n;
export const SIM_POOL = at(0xb1);
export const SIM_KEYSTORE = at(0xa5);
export const SIM_POLICY = at(0xa7);
export const SIM_QUEUE = at(0xa8);
const SIM_VERIFIER = at(0xa9);
export const SIM_TOKEN = at(0xc0);
export const SIM_START_BLOCK = 10;
const BLOCK_SECONDS = 12n;
/** How far the finalized block trails the head. */
export const SIM_FINALITY = 64;
const CHECKPOINT_EVERY = 16;
const CHECKPOINT_MAX_AGE = 600n;
const WINDOW = 86_400n;
export const SIM_QUEUE_DELAY = 86_400n;
/** How long the simulated keystore accepts a root. */
export const SIM_ROOT_WINDOW = 3_600n;
/** What the simulated node answers every gas estimate with. */
export const SIM_GAS_ESTIMATE = 1_000_000n;

const word = (v: bigint): string => toBeHex(v, 32);
const abi = AbiCoder.defaultAbiCoder();

const VIEWS = new Interface([
  "function currentRoot() view returns (bytes32)",
  "function rootWindow() view returns (uint256)",
  "function allowance(address,address) view returns (uint256)",
  "function balanceOf(address) view returns (uint256)",
  "function approve(address,uint256) returns (bool)",
  "function assetPolicy() view returns (address)",
  "function verifier(uint256) view returns (address)",
  "function verify(bytes,bytes32[]) view returns (bool)",
  "function exitQueue() view returns (address)",
  "function paused() view returns (bool)",
  "function ruleOf(address) view returns (tuple(bool allowed, bool denied, bool capped, uint128 depositCap, uint128 poolCap))",
  "function capsLifted() view returns (bool)",
  "function mode() view returns (uint8)",
  "function outflowRemaining(address) view returns (uint256 instant, uint256 total, uint256 nextWindowAt)",
  "event PayoutBooked(uint256 indexed id, address indexed asset, address indexed recipient, uint256 value, uint256 releaseAt)",
  "error EntryAboveDepositCap(address asset, uint256 cap, uint256 amount)",
  "error DailyOutflowLimitReached(address asset, uint256 remaining, uint256 nextWindowAt)",
]);

interface SimLog {
  readonly address: string;
  readonly topics: readonly string[];
  readonly data: string;
  readonly blockNumber: number;
  readonly txHash: string;
  readonly index: number;
}

interface PoolView {
  readonly block: number;
  readonly leafCount: number;
  readonly checkpoint: { root: string; leafCount: number; savedAt: bigint };
}

class SimRevert extends Error {
  constructor(readonly data: string) {
    super("execution reverted");
  }
}
const refuse = (name: string, args: unknown[] = []): never => {
  const face =
    DARK_POOL_INTERFACE.getError(name) === null ? VIEWS : DARK_POOL_INTERFACE;
  throw new SimRevert(face.encodeErrorResult(name, args));
};

export interface SimOptions {
  readonly depositCap?: bigint;
  readonly instant?: bigint;
  readonly daily?: bigint;
}

export class SimChain {
  head = SIM_START_BLOCK;
  time = 1_800_000_000n;
  /** While true, sent transactions wait instead of landing. */
  holdTransactions = false;
  /** While true, the pool's verifiers refuse every proof. */
  refusesProofs = false;
  readonly pending: { hash: string; from: string; to: string; data: string }[] =
    [];
  /** Every transaction the chain was handed, in order. */
  readonly sent: { from: string; to: string; data: string; gas?: bigint }[] =
    [];
  readonly #logs: SimLog[] = [];
  readonly #views: PoolView[] = [];
  readonly #stamps = new Map<string, bigint>();
  readonly #nullifiers = new Set<string>();
  readonly #receipts = new Map<string, { block: number; status: string }>();
  readonly #balances = new Map<string, bigint>();
  readonly #allowances = new Map<string, bigint>();
  readonly #compliance: AffinePoint;
  readonly #options: Required<SimOptions>;
  #tree: Tree;
  #foreign = 0n;
  #out = { day: 0n, instant: 0n, total: 0n, inflow: 0n };
  #payouts = 0n;
  /** The last action a fee can name. */
  #paired = { boundHash: 0n, key: 0n };

  private constructor(
    tree: Tree,
    compliance: AffinePoint,
    options: Required<SimOptions>,
  ) {
    this.#tree = tree;
    this.#compliance = compliance;
    this.#options = options;
  }

  static async start(options: SimOptions = {}): Promise<SimChain> {
    const tree = await noteTreeFromHistory({
      chainId: SIM_CHAIN_ID,
      complianceKeys: [],
      actions: [],
      keystores: [],
    } as unknown as Parameters<typeof noteTreeFromHistory>[0]);
    const chain = new SimChain(tree, await fixedBase(0xc0ffeen), {
      depositCap: options.depositCap ?? 1_000_000_000n,
      instant: options.instant ?? 1_250_000_000n,
      daily: options.daily ?? 6_250_000_000n,
    });
    const genesis = word((await genesisLeaf(SIM_CHAIN_ID)).toBigInt());
    chain.#emit("GenesisSeeded", [SIM_CHAIN_ID, genesis]);
    chain.#emit("ComplianceKeyRotated", [
      0n,
      1n,
      chain.#compliance.x,
      chain.#compliance.y,
    ]);
    chain.#saveCheckpoint();
    return chain;
  }

  get leafCount(): number {
    return this.#tree.nextLeafIndex;
  }

  balanceOf(token: string, holder: string): bigint {
    return (
      this.#balances.get(`${getAddress(token)}:${getAddress(holder)}`) ?? 0n
    );
  }

  mint(token: string, holder: string, value: bigint): void {
    this.#move(token, holder, value);
  }

  #move(token: string, holder: string, delta: bigint): void {
    this.#balances.set(
      `${getAddress(token)}:${getAddress(holder)}`,
      this.balanceOf(token, holder) + delta,
    );
  }

  mine(blocks = 1): void {
    this.head += blocks;
    this.time += BLOCK_SECONDS * BigInt(blocks);
  }

  /** Another user's deposit: one more leaf this wallet cannot open. */
  async foreignDeposit(count = 1): Promise<void> {
    for (let i = 0; i < count; i++) {
      this.mine();
      const n = ++this.#foreign;
      this.#emit("SenderRecord", [n, n + 1n]);
      await this.#insert(0xf0_0000n + n, n, [n, n, n, n, n]);
      this.#checkpointIfDue();
    }
  }

  /** Lands every held transaction, each in a block of its own. */
  async release(): Promise<void> {
    for (const tx of this.pending.splice(0)) await this.#land(tx);
  }

  #emit(name: string, args: unknown[], txHash = word(BigInt(this.head))): void {
    const face =
      name === "PayoutBooked"
        ? VIEWS
        : POOL_EVENTS.getEvent(name) === null
          ? POOL_PASSIVE_EVENTS
          : POOL_EVENTS;
    this.#logs.push({
      address: name === "PayoutBooked" ? SIM_QUEUE : SIM_POOL,
      ...face.encodeEventLog(name, args),
      blockNumber: this.head,
      txHash,
      index: this.#logs.length,
    });
  }

  #saveCheckpoint(): void {
    const root = word(this.#tree.getRoot().toBigInt());
    this.#stamps.set(root, this.time);
    this.#emit("CheckpointSaved", [root, BigInt(this.leafCount)]);
    this.#snapshot({ root, leafCount: this.leafCount, savedAt: this.time });
  }

  #snapshot(checkpoint: PoolView["checkpoint"]): void {
    this.#views.push({
      block: this.head,
      leafCount: this.leafCount,
      checkpoint,
    });
  }

  #latest(): PoolView["checkpoint"] {
    return (this.#views.at(-1) as PoolView).checkpoint;
  }

  #checkpointIfDue(): void {
    const cp = this.#latest();
    const waiting = this.leafCount - cp.leafCount;
    if (
      waiting > 0 &&
      (waiting >= CHECKPOINT_EVERY ||
        this.time >= cp.savedAt + CHECKPOINT_MAX_AGE)
    )
      this.#saveCheckpoint();
    else this.#snapshot(cp);
  }

  async #insert(
    leaf: bigint,
    ephX: bigint,
    ciphertext: readonly bigint[],
    memo?: { tag: bigint; cekWrap: bigint },
    txHash?: string,
  ): Promise<void> {
    const index = BigInt(this.leafCount);
    await this.#tree.insert(new Fr(leaf));
    if (memo === undefined)
      this.#emit(
        "NewNote",
        [index, word(leaf), ephX, ciphertext.map(word)],
        txHash,
      );
    else
      this.#emit(
        "NewPrivateMemo",
        [index, word(leaf), memo.tag, ephX, memo.cekWrap, ciphertext.map(word)],
        txHash,
      );
  }

  #window(): { instant: bigint; total: bigint } {
    const day = this.time / WINDOW;
    if (this.#out.day !== day)
      this.#out = { day, instant: 0n, total: 0n, inflow: 0n };
    const o = this.#out;
    const room = (cap: bigint, used: bigint) => (cap > used ? cap - used : 0n);
    const total = room(this.#options.daily + o.inflow, o.total);
    const instant = room(this.#options.instant + o.inflow, o.instant);
    return { instant: instant < total ? instant : total, total };
  }

  /** Runs a call from `from` against the pool or a token: every check first, then the returned step applies it. */
  #prepare(
    from: string,
    to: string,
    data: string,
  ): (txHash: string) => Promise<void> {
    if (getAddress(to) !== SIM_POOL) {
      const call = VIEWS.parseTransaction({ data });
      if (call?.name !== "approve") throw new Error(`no contract at ${to}`);
      const [spender, value] = call.args as unknown as [string, bigint];
      return () => {
        this.#allowances.set(`${getAddress(to)}:${from}:${spender}`, value);
        return Promise.resolve();
      };
    }
    const call = DARK_POOL_INTERFACE.parseTransaction({ data });
    if (call === null) throw new Error(`the pool has no ${data.slice(0, 10)}`);
    if (call.name === "checkpoint")
      return () => {
        if (this.leafCount > this.#latest().leafCount) this.#saveCheckpoint();
        return Promise.resolve();
      };
    const pi = (call.args[1] as string[]).map((w) => BigInt(w));
    const ctx = call.args[2] as {
      submitter: string;
      expiry: bigint;
      record: [bigint, bigint];
    };
    const spend = {
      deposit: { id: 0n, root: 0, nf: [] as number[] },
      withdraw: { id: 1n, root: 9, nf: [8] },
      withdrawFee: { id: 1n, root: 9, nf: [8] },
      privateTransfer: { id: 2n, root: 7, nf: [6] },
      join: { id: 3n, root: 8, nf: [6, 7] },
      split: { id: 4n, root: 7, nf: [6] },
    }[call.name];
    if (spend === undefined)
      throw new Error(`the simulated pool does not run ${call.name}`);
    if (ctx.submitter !== ZeroAddress && getAddress(ctx.submitter) !== from)
      refuse("SubmitterMismatch", [ctx.submitter, from]);
    if (ctx.expiry !== 0n && this.time > ctx.expiry)
      refuse("BoundParamsExpired", [ctx.expiry, this.time]);
    const bound = boundParamsHash({
      chainId: SIM_CHAIN_ID,
      pool: SIM_POOL,
      circuitId: spend.id,
      submitter: ctx.submitter,
      expiry: ctx.expiry,
      dataHash: dataHash([ctx.record[0], ctx.record[1]]),
      ...(call.name === "withdraw"
        ? {
            actionParams: withdrawActionParams(
              toBeHex(pi[6], 20),
              call.args[3] as string,
            ),
          }
        : {}),
      ...(call.name === "withdrawFee"
        ? {
            actionParams: feeActionParams(
              toBeHex(pi[6], 20),
              feeIntentHash(
                this.#paired.boundHash,
                this.#paired.key,
                call.args[3] as string,
              ),
            ),
          }
        : {}),
    });
    if (bound !== pi[0]) refuse("BoundParamsMismatch", [bound, pi[0]]);
    if (spend.root > 0) {
      const stamp = this.#stamps.get(word(pi[spend.root]));
      if (stamp === undefined) refuse("InvalidRoot");
      if (pi[1] >> 64n !== stamp)
        refuse("RootTimeMismatch", [word(pi[spend.root]), pi[1]]);
    }
    for (const i of spend.nf)
      if (this.#nullifiers.has(word(pi[i]))) refuse("NullifierAlreadySpent");
    const self = (i: number, ct = i + 2) =>
      [pi[i], pi[i + 1], pi.slice(ct, ct + 5)] as const;
    let pay: { token: string; recipient: string; value: bigint } | null = null;
    if (call.name === "deposit") {
      const token = toBeHex(pi[6] & ((1n << 160n) - 1n), 20);
      if (pi[5] > this.#options.depositCap)
        refuse("EntryAboveDepositCap", [
          token,
          this.#options.depositCap,
          pi[5],
        ]);
      const key = `${getAddress(token)}:${from}:${SIM_POOL}`;
      if (
        (this.#allowances.get(key) ?? 0n) < pi[5] ||
        this.balanceOf(token, from) < pi[5]
      )
        refuse("SafeERC20FailedOperation", [token]);
    } else if (call.name.startsWith("withdraw")) {
      pay = {
        token: toBeHex(pi[10] & ((1n << 160n) - 1n), 20),
        recipient: toBeHex(pi[6], 20),
        value: pi[7],
      };
      const { total } = this.#window();
      if (pay.value > total)
        refuse("DailyOutflowLimitReached", [
          pay.token,
          total,
          (this.time / WINDOW + 1n) * WINDOW,
        ]);
    }
    return async (txHash) => {
      const emit = (name: string, args: unknown[]) =>
        this.#emit(name, args, txHash);
      emit("SenderRecord", [ctx.record[0], ctx.record[1]]);
      for (const i of spend.nf) {
        this.#nullifiers.add(word(pi[i]));
        emit("NullifierSpent", [word(pi[i])]);
      }
      this.#paired = { boundHash: pi[0], key: pi[spend.nf[0] ?? 3] };
      switch (call.name) {
        case "deposit": {
          const token = toBeHex(pi[6] & ((1n << 160n) - 1n), 20);
          const key = `${getAddress(token)}:${from}:${SIM_POOL}`;
          this.#allowances.set(key, (this.#allowances.get(key) ?? 0n) - pi[5]);
          this.#move(token, from, -pi[5]);
          this.#move(token, SIM_POOL, pi[5]);
          this.#window();
          this.#out.inflow += pi[5];
          emit("Deposited", [from, token, pi[5]]);
          await this.#insert(...self(3, 7), undefined, txHash);
          break;
        }
        case "withdraw":
        case "withdrawFee": {
          await this.#insert(...self(11), undefined, txHash);
          const p = pay as NonNullable<typeof pay>;
          if (p.value > 0n) {
            const { instant } = this.#window();
            this.#out.total += p.value;
            this.#move(p.token, SIM_POOL, -p.value);
            if (p.value <= instant) {
              this.#out.instant += p.value;
              this.#move(p.token, p.recipient, p.value);
            } else {
              this.#move(p.token, SIM_QUEUE, p.value);
              emit("PayoutBooked", [
                this.#payouts++,
                p.token,
                p.recipient,
                p.value,
                this.time + SIM_QUEUE_DELAY,
              ]);
            }
          }
          emit("Withdrawal", [word(pi[8]), p.recipient, from]);
          break;
        }
        case "privateTransfer":
          await this.#insert(
            pi[8],
            pi[9],
            pi.slice(12, 19),
            { tag: pi[10], cekWrap: pi[11] },
            txHash,
          );
          await this.#insert(...self(19), undefined, txHash);
          break;
        case "join":
          await this.#insert(...self(9), undefined, txHash);
          break;
        case "split":
          await this.#insert(...self(8), undefined, txHash);
          await this.#insert(...self(15), undefined, txHash);
          break;
      }
      this.#checkpointIfDue();
    };
  }

  async #land(tx: {
    hash: string;
    from: string;
    to: string;
    data: string;
  }): Promise<void> {
    this.mine();
    let status = "0x1";
    try {
      await this.#prepare(tx.from, tx.to, tx.data)(tx.hash);
    } catch (err) {
      if (!(err instanceof SimRevert)) throw err;
      status = "0x0";
    }
    this.#receipts.set(tx.hash, { block: this.head, status });
  }

  /** Hands the chain a call as `from`, the way a relayer's own node would. */
  async submit(from: string, to: string, data: string): Promise<string> {
    this.sent.push({ from, to: getAddress(to), data });
    const tx = {
      hash: keccak256(
        abi.encode(
          ["address", "bytes", "uint256"],
          [from, data, BigInt(this.sent.length)],
        ),
      ),
      from: getAddress(from),
      to,
      data,
    };
    if (this.holdTransactions) this.pending.push(tx);
    else await this.#land(tx);
    return tx.hash;
  }

  /** Lands a payment the way the EntryPoint and the payment adapter do: the wallet's action, then its fee, in one
   *  transaction of `exit`, or neither. Null when the pool refuses one of them. */
  async submitPaid(
    exit: string,
    adapter: string,
    payment: {
      readonly paired: { readonly target: string; readonly call: string };
      readonly fee: {
        readonly proof: string;
        readonly publicInputs: readonly string[];
        readonly context: unknown;
      };
    },
    executionId: string,
  ): Promise<string | null> {
    const { paired, fee } = payment;
    const caller = getAddress(adapter);
    const data = DARK_POOL_INTERFACE.encodeFunctionData("withdrawFee", [
      fee.proof,
      fee.publicInputs,
      fee.context,
      executionId,
    ]);
    const before = this.#paired;
    try {
      const act = this.#prepare(caller, paired.target, paired.call);
      const words = DARK_POOL_INTERFACE.parseTransaction({ data: paired.call })
        ?.args[1] as string[];
      const transfer = words.length === 26;
      this.#paired = {
        boundHash: BigInt(words[0]),
        key: BigInt(words[transfer ? 6 : 8]),
      };
      const pay = this.#prepare(caller, SIM_POOL, data);
      this.mine();
      this.sent.push({ from: exit, to: adapter, data });
      const txHash = keccak256(data);
      await act(txHash);
      await pay(txHash);
      this.#receipts.set(txHash, { block: this.head, status: "0x1" });
      return txHash;
    } catch (err) {
      if (!(err instanceof SimRevert)) throw err;
      this.#paired = before;
      return null;
    }
  }

  #view(blockTag: unknown): PoolView {
    const block =
      typeof blockTag === "string" && blockTag.startsWith("0x")
        ? Number(blockTag)
        : this.head;
    const seen = this.#views.filter((v) => v.block <= block).at(-1);
    if (seen === undefined) throw new Error(`no pool at block ${block}`);
    return seen;
  }

  #call(from: string, to: string, data: string, tag: unknown): string {
    const target = getAddress(to);
    const pool = DARK_POOL_INTERFACE.parseTransaction({ data });
    if (
      target === SIM_POOL &&
      pool !== null &&
      VIEWS.getFunction(pool.name) === null
    ) {
      const cp = this.#view(tag).checkpoint;
      const result = (values: unknown[]) =>
        DARK_POOL_INTERFACE.encodeFunctionResult(pool.name, values);
      switch (pool.name) {
        case "getNextLeafIndex":
          return result([this.#view(tag).leafCount]);
        case "latestCheckpoint":
          return result([cp.root, cp.leafCount, cp.savedAt]);
        case "getCurrentRoot":
          return result([cp.root]);
        case "rootStamp":
          return result([
            this.#stamps.get(pool.args[0] as string) ?? 0n,
            false,
          ]);
        case "isNullifierSpent":
          return result([this.#nullifiers.has(pool.args[0] as string)]);
        case "complianceKey":
          return result([this.#compliance.x, this.#compliance.y, 1n]);
        case "spendContext":
          return result([SIM_KEYSTORE, 0n, 0n, 0n]);
        default:
          this.#prepare(getAddress(from), to, data);
          return "0x";
      }
    }
    const view = VIEWS.parseTransaction({ data });
    if (view === null)
      throw new Error(`no function ${data.slice(0, 10)} at ${target}`);
    const result = (values: unknown[]) =>
      VIEWS.encodeFunctionResult(view.name, values);
    const [a, b] = view.args as unknown as [string, string];
    switch (view.name) {
      case "currentRoot":
        return result([word(EMPTY_ROOT)]);
      case "rootWindow":
        return result([SIM_ROOT_WINDOW]);
      case "allowance":
        return result([this.#allowances.get(`${target}:${a}:${b}`) ?? 0n]);
      case "balanceOf":
        return result([this.balanceOf(target, a)]);
      case "approve":
        return result([true]);
      case "assetPolicy":
        return result([SIM_POLICY]);
      case "exitQueue":
        return result([SIM_QUEUE]);
      case "verifier":
        return result([SIM_VERIFIER]);
      case "verify":
        return result([!this.refusesProofs]);
      case "paused":
      case "capsLifted":
        return result([false]);
      case "mode":
        return result([0]);
      case "ruleOf":
        return result([
          [true, false, true, this.#options.depositCap, 25_000_000_000n],
        ]);
      case "outflowRemaining": {
        const w = this.#window();
        return result([w.instant, w.total, (this.time / WINDOW + 1n) * WINDOW]);
      }
      default:
        throw new Error(`the simulated chain does not answer ${view.name}`);
    }
  }

  /** One JSON-RPC request, answered the way a node answers it. */
  async rpc(method: string, params: readonly unknown[]): Promise<unknown> {
    const quantity = (v: bigint | number) => `0x${BigInt(v).toString(16)}`;
    switch (method) {
      case "eth_chainId":
        return quantity(SIM_CHAIN_ID);
      case "eth_blockNumber":
        return quantity(this.head);
      case "eth_gasPrice":
      case "eth_maxPriorityFeePerGas":
        return "0x1";
      case "eth_getTransactionCount":
        return quantity(this.sent.length);
      case "eth_getBlockByNumber": {
        const tag = params[0] as string;
        const n = tag.startsWith("0x")
          ? Number(tag)
          : tag === "finalized"
            ? Math.max(0, this.head - SIM_FINALITY)
            : this.head;
        return {
          number: quantity(n),
          hash: word(BigInt(n) + 0x1000n),
          parentHash: word(BigInt(n) + 0xfffn),
          timestamp: quantity(
            this.time - BLOCK_SECONDS * BigInt(this.head - n),
          ),
          nonce: "0x0000000000000000",
          difficulty: "0x0",
          gasLimit: "0x1c9c380",
          gasUsed: "0x0",
          miner: ZeroAddress,
          extraData: "0x",
          baseFeePerGas: "0x1",
          transactions: [],
        };
      }
      case "eth_getLogs": {
        const f = params[0] as {
          address: string | string[];
          fromBlock: string;
          toBlock: string;
        };
        const wanted = new Set([f.address].flat().map((a) => getAddress(a)));
        return this.#logs
          .filter(
            (l) =>
              wanted.has(l.address) &&
              l.blockNumber >= Number(f.fromBlock) &&
              l.blockNumber <= Number(f.toBlock),
          )
          .map((l) => this.#wireLog(l));
      }
      case "eth_call": {
        const tx = params[0] as { from?: string; to: string; data: string };
        return this.#call(tx.from ?? ZeroAddress, tx.to, tx.data, params[1]);
      }
      case "eth_estimateGas": {
        const tx = params[0] as { from?: string; to: string; data: string };
        this.#prepare(getAddress(tx.from ?? ZeroAddress), tx.to, tx.data);
        return toBeHex(SIM_GAS_ESTIMATE);
      }
      case "eth_sendRawTransaction": {
        const tx = Transaction.from(params[0] as string);
        if (tx.from === null || tx.to === null || tx.hash === null)
          throw new Error("unsigned transaction");
        if (tx.chainId !== SIM_CHAIN_ID) throw new Error("wrong chain id");
        this.sent.push({
          from: tx.from,
          to: tx.to,
          data: tx.data,
          gas: tx.gasLimit,
        });
        const held = {
          hash: tx.hash,
          from: tx.from,
          to: tx.to,
          data: tx.data,
        };
        if (this.holdTransactions) this.pending.push(held);
        else await this.#land(held);
        return tx.hash;
      }
      case "eth_getTransactionReceipt": {
        const hash = params[0] as string;
        const r = this.#receipts.get(hash);
        if (r === undefined) return null;
        return {
          transactionHash: hash,
          transactionIndex: "0x0",
          blockNumber: quantity(r.block),
          blockHash: word(BigInt(r.block) + 0x1000n),
          from: ZeroAddress,
          to: SIM_POOL,
          contractAddress: null,
          status: r.status,
          type: "0x2",
          gasUsed: "0xf4240",
          cumulativeGasUsed: "0xf4240",
          effectiveGasPrice: "0x1",
          logsBloom: `0x${"00".repeat(256)}`,
          logs: this.#logs
            .filter((l) => l.txHash === hash)
            .map((l) => this.#wireLog(l)),
        };
      }
      default:
        throw new Error(`the simulated chain does not answer ${method}`);
    }
  }

  #wireLog(l: SimLog): Record<string, unknown> {
    return {
      address: l.address,
      blockNumber: `0x${l.blockNumber.toString(16)}`,
      blockHash: word(BigInt(l.blockNumber) + 0x1000n),
      transactionHash: l.txHash,
      transactionIndex: "0x0",
      logIndex: `0x${l.index.toString(16)}`,
      removed: false,
      topics: [...l.topics],
      data: l.data,
    };
  }
}

/** What a node of the simulated chain does differently from an honest one. */
export interface NodeFault {
  /** Thrown instead of answering, when it returns an error for this request. */
  readonly refuse?: (
    method: string,
    params: readonly unknown[],
  ) => Error | null;
  /** Rewrites the answer. */
  readonly rewrite?: (method: string, answer: unknown) => unknown;
}

/** One node of the simulated chain, which records every request it was sent. */
export class SimNode extends JsonRpcProvider {
  readonly seen: { method: string; params: readonly unknown[] }[] = [];
  fault: NodeFault = {};

  constructor(readonly chain: SimChain) {
    super("http://127.0.0.1:1", Network.from(SIM_CHAIN_ID), {
      staticNetwork: Network.from(SIM_CHAIN_ID),
      batchMaxCount: 1,
      cacheTimeout: -1,
      pollingInterval: 5,
    });
  }

  count(method: string): number {
    return this.seen.filter((r) => r.method === method).length;
  }

  override async _send(
    payload: JsonRpcPayload | JsonRpcPayload[],
  ): Promise<JsonRpcResult[]> {
    const out: JsonRpcResult[] = [];
    for (const p of [payload].flat()) {
      const params = p.params as readonly unknown[];
      this.seen.push({ method: p.method, params });
      const refused = this.fault.refuse?.(p.method, params);
      if (refused) throw refused;
      try {
        const result = await this.chain.rpc(p.method, params);
        out.push({
          id: p.id,
          result: this.fault.rewrite?.(p.method, result) ?? result,
        });
      } catch (err) {
        if (!(err instanceof SimRevert)) throw err;
        out.push({
          id: p.id,
          error: { code: 3, message: err.message, data: err.data },
        } as unknown as JsonRpcResult);
      }
    }
    return out;
  }
}

async function selfWords(
  note: Note,
  eph: bigint,
  nkX: bigint,
  compliance: AffinePoint,
): Promise<bigint[]> {
  const leaf = await noteLeaf(note);
  return [
    leaf,
    (await fixedBase(eph)).x,
    ...(await encryptWords(
      await cekFor(eph, compliance),
      { leaf },
      selfPlaintext(note, nkX),
    )),
  ];
}

const prefix = (c: SpendContextWitness): bigint[] => [
  c.boundParamsHash,
  c.timeWord,
  c.ksRoot,
  c.hookRoot,
  c.compliancePk.x,
  c.compliancePk.y,
];

const spent = (
  s: SpenderWitness,
  i: { note: Note; index: bigint },
): Promise<bigint> => nullifier(s.nk, s.cMint, i.note.psi, i.index);

const rootOf = async (i: {
  note: Note;
  index: bigint;
  path: readonly bigint[];
}): Promise<bigint> =>
  (
    await foldPath(
      new Fr(await noteLeaf(i.note)),
      i.index,
      i.path.map((s) => new Fr(s)),
    )
  ).toBigInt();

const statement = (words: bigint[]): ProvedStatement => ({
  proof: new Uint8Array(32),
  publicInputs: words.map(word),
});

/** Each circuit's public inputs from its witness, in the pool's order, behind a proof of zeros. */
export const simProver: ClientProver = {
  runsOn: "device",
  deposit: async (w) => {
    const [leaf, ephX, ...ct] = await selfWords(
      w.note,
      w.eph,
      w.nkPub.x,
      w.compliancePk,
    );
    return statement([
      w.boundParamsHash,
      w.compliancePk.x,
      w.compliancePk.y,
      leaf,
      ephX,
      w.note.value,
      w.note.assetId,
      ...ct,
    ]);
  },
  withdraw: async (w) => {
    const c = w.context.compliancePk;
    return statement([
      ...prefix(w.context),
      w.recipient,
      w.withdrawValue,
      await spent(w.spender, w.input),
      await rootOf(w.input),
      w.input.note.assetId,
      ...(await selfWords(
        w.change.note,
        w.change.eph,
        (await fixedBase(w.spender.nk)).x,
        c,
      )),
    ]);
  },
  transfer: async (w) => {
    const c = w.context.compliancePk;
    const p = w.payment;
    const leaf = await noteLeaf(p.note);
    const cek = await cekFor(p.eph, c);
    return statement([
      ...prefix(w.context),
      await spent(w.spender, w.input),
      await rootOf(w.input),
      leaf,
      (await fixedBase(p.eph)).x,
      p.payeeView.x,
      await wrapCek(cek, p.eph, p.payeeView),
      ...(await encryptWords(
        cek,
        { leaf },
        paymentPlaintext(p.note, p.payeeNkX, [p.memo[0], p.memo[1]]),
      )),
      ...(await selfWords(
        w.change.note,
        w.change.eph,
        (await fixedBase(w.spender.nk)).x,
        c,
      )),
    ]);
  },
  split: async (w) => {
    const c = w.context.compliancePk;
    const nkX = (await fixedBase(w.spender.nk)).x;
    const [o1, o2] = w.outputs;
    return statement([
      ...prefix(w.context),
      await spent(w.spender, w.input),
      await rootOf(w.input),
      ...(await selfWords(o1.note, o1.eph, nkX, c)),
      ...(await selfWords(o2.note, o2.eph, nkX, c)),
    ]);
  },
  join: async (w) => {
    const c = w.context.compliancePk;
    const [a, b] = w.inputs;
    return statement([
      ...prefix(w.context),
      await spent(w.spender, a),
      await spent(w.spender, b),
      await rootOf(a),
      ...(await selfWords(
        w.output.note,
        w.output.eph,
        (await fixedBase(w.spender.nk)).x,
        c,
      )),
    ]);
  },
};

export const SIM_ASSET = assetId(BigInt(SIM_TOKEN), SIM_CHAIN_ID);
