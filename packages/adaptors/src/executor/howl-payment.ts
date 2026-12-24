import { feeActionParams, feeIntentHash } from "@hisoka/wallets/note";
import {
  BOUND_PARAMS_HASH_WORD,
  DEPOSIT_WORDS,
  JOIN_WORDS,
  SPLIT_WORDS,
  type StatementLayout,
  SWAP_SIDE_WORDS,
  TRANSFER_WORDS,
  WITHDRAW_WORDS,
} from "@hisoka/wallets/tx";
import {
  AbiCoder,
  dataLength,
  dataSlice,
  type FunctionFragment,
  getAddress,
  getBytes,
  hexlify,
  type Interface,
  isHexString,
  type Result,
  ZeroAddress,
} from "ethers";
import { AdaptorError } from "../errors.js";
import {
  BUNDLE_EXECUTOR_INTERFACE,
  DARK_POOL_INTERFACE,
  HOWL_PAYMENT_TUPLE,
  KAGE_SETTLEMENT_INTERFACE,
  WETH_ROUTER_INTERFACE,
} from "./abi.js";
import { CHECKPOINT_BASE_GAS } from "./checkpoint.js";
import {
  contextTuple,
  statementWords,
  withdrawBoundHash,
} from "./statement.js";
import type { BoundContext, BoundProof } from "./types.js";

const ZERO_BYTES32 = `0x${"00".repeat(32)}`;
const BASIS_POINTS = 10_000n;
const ADDRESS_BITS = 160n;
const CHAIN_ID_BITS = 64n;

interface Statement {
  readonly layout: StatementLayout;
  readonly publicInputs: readonly string[];
  /** The only caller the pool accepts for it, when the call carries a bound context. */
  readonly submitter?: string;
}

interface PoolEntrypoint {
  readonly signature: string;
  readonly fragment: FunctionFragment;
  /** The statements the call carries, in the order the pool runs them. */
  statements(args: Result): readonly Statement[];
  /** Calls the entrypoint forwards after its own statements. */
  nestedCalls?(args: Result): readonly string[];
}

function entry(
  iface: Interface,
  name: string,
  statements: PoolEntrypoint["statements"],
  nestedCalls?: PoolEntrypoint["nestedCalls"],
): [string, PoolEntrypoint] {
  const fragment = iface.getFunction(name);
  if (fragment === null) {
    throw new AdaptorError(`no ${name} fragment in the adaptor ABI`);
  }
  return [
    fragment.selector,
    {
      signature: fragment.format("sighash"),
      fragment,
      statements,
      ...(nestedCalls === undefined ? {} : { nestedCalls }),
    },
  ];
}

const one =
  (layout: StatementLayout): PoolEntrypoint["statements"] =>
  (args) => [
    {
      layout,
      publicInputs: args[1] as string[],
      submitter: (args[2] as Result)[0] as string,
    },
  ];

const sides: PoolEntrypoint["statements"] = (args) =>
  [0, 1].map((side) => ({
    layout: SWAP_SIDE_WORDS,
    publicInputs: (args[side] as Result)[1] as string[],
  }));

/**
 * Every entrypoint that makes the pool run a note statement: the pool's own actions, the adaptors that forward a
 * withdraw or a deposit, and the Kage settlement. `BundleExecutor.execute` is searched through its bound calls too.
 */
const POOL_ENTRYPOINTS: ReadonlyMap<string, PoolEntrypoint> = new Map([
  entry(DARK_POOL_INTERFACE, "deposit", one(DEPOSIT_WORDS)),
  entry(DARK_POOL_INTERFACE, "withdraw", one(WITHDRAW_WORDS)),
  entry(DARK_POOL_INTERFACE, "withdrawFee", one(WITHDRAW_WORDS)),
  entry(DARK_POOL_INTERFACE, "withdrawToAdaptor", one(WITHDRAW_WORDS)),
  entry(DARK_POOL_INTERFACE, "privateTransfer", one(TRANSFER_WORDS)),
  entry(DARK_POOL_INTERFACE, "join", one(JOIN_WORDS)),
  entry(DARK_POOL_INTERFACE, "split", one(SPLIT_WORDS)),
  entry(DARK_POOL_INTERFACE, "settlePair", sides),
  entry(KAGE_SETTLEMENT_INTERFACE, "settleSwap", sides),
  entry(WETH_ROUTER_INTERFACE, "depositETH", one(DEPOSIT_WORDS)),
  entry(WETH_ROUTER_INTERFACE, "withdrawETH", one(WITHDRAW_WORDS)),
  entry(BUNDLE_EXECUTOR_INTERFACE, "execute", one(WITHDRAW_WORDS), (args) =>
    (args[3] as unknown as readonly { data: string }[]).map(
      (call) => call.data,
    ),
  ),
]);

/** A module settlement's statement layout is the module's own, so its nullifiers cannot be read here. */
const MODULE_SETTLE_SELECTOR =
  DARK_POOL_INTERFACE.getFunction("settle")!.selector;

/** A completed posting spends no note, and a fee after it pairs with the posting's own bound hash and leaf. */
const COMPLETE_POSTING_SELECTOR =
  DARK_POOL_INTERFACE.getFunction("completePosting")!.selector;

/** Bundles nested inside bound calls are searched to this depth; a deeper action is refused, not passed. */
const MAX_BUNDLE_DEPTH = 4;

interface DecodedCall {
  readonly entrypoint: PoolEntrypoint;
  readonly statements: readonly Statement[];
  readonly nestedCalls: readonly string[];
}

function decodePoolCall(what: string, data: string): DecodedCall | null {
  if (dataLength(data) < 4) return null;
  const selector = dataSlice(data, 0, 4);
  if (selector === MODULE_SETTLE_SELECTOR) {
    throw new AdaptorError(
      `${what} calls the pool's module settlement directly; its statement layout belongs to the module, so its spends cannot be checked against the fee note`,
    );
  }
  const entrypoint = POOL_ENTRYPOINTS.get(selector);
  if (entrypoint === undefined) return null;
  let statements: readonly Statement[];
  let nestedCalls: readonly string[];
  try {
    const args = AbiCoder.defaultAbiCoder().decode(
      entrypoint.fragment.inputs,
      dataSlice(data, 4),
    );
    statements = entrypoint.statements(args);
    nestedCalls = entrypoint.nestedCalls?.(args) ?? [];
  } catch {
    throw new AdaptorError(
      `${what} carries a ${entrypoint.signature} call whose arguments do not decode`,
    );
  }
  for (const s of statements) {
    statementWords(`${what} ${entrypoint.signature}`, s.publicInputs, s.layout);
  }
  return { entrypoint, statements, nestedCalls };
}

/** Every nullifier `data` makes the pool spend, with the entrypoint and statement word that carries it. */
function spentNullifiers(
  what: string,
  data: string,
  depth: number,
): { nullifier: string; signature: string; word: number }[] {
  const decoded = decodePoolCall(what, data);
  if (decoded === null) return [];
  const spent = decoded.statements.flatMap((s) =>
    s.layout.nullifiers.map((word) => ({
      nullifier: s.publicInputs[word]!.toLowerCase(),
      signature: decoded.entrypoint.signature,
      word,
    })),
  );
  if (decoded.nestedCalls.length === 0) return spent;
  if (depth >= MAX_BUNDLE_DEPTH) {
    throw new AdaptorError(
      `${what} nests bundles deeper than ${MAX_BUNDLE_DEPTH}; refused because its spends cannot all be checked against the fee note`,
    );
  }
  for (const call of decoded.nestedCalls) {
    spent.push(...spentNullifiers(what, call, depth + 1));
  }
  return spent;
}

/** The action a fee pays for, as `HowlPaymentAdapter.Payment` names it. */
export interface PairedAction {
  /** The contract the action is sent to: the pool, or an adaptor that calls it. Never the adapter or the fee token. */
  readonly target: string;
  readonly call: string;
  /** The action's bound_params_hash, as its proof carries it. */
  readonly boundHash: bigint;
  /** The action's first input nullifier, or a deposit's output leaf. */
  readonly key: bigint;
}

/**
 * The paired action of a call to the pool or to an adaptor that forwards a statement to it: the bound hash and
 * pairing key are read from the call's first statement, the one a fee pairs with (a pair settlement: its first side).
 * A bundle whose bound calls name a pool action of this package's table or a posting's completion is refused, since
 * the fee then pairs with the last of them, and so is a completed posting itself, which pairs by a leaf the calldata
 * does not carry; build their `PairedAction` by hand. A bound call that reaches the pool through another contract is
 * not seen here: the payment then reverts uncharged.
 */
export function pairedPoolAction(target: string, call: string): PairedAction {
  const what = "Paired action";
  const data = hexlify(call);
  const decoded = decodePoolCall(what, data);
  if (decoded === null) {
    throw new AdaptorError(
      `${what} ${dataLength(data) < 4 ? "has no selector" : dataSlice(data, 0, 4)} is not a pool action this package can read a pairing from`,
    );
  }
  for (const nested of decoded.nestedCalls) {
    if (
      (dataLength(nested) >= 4 &&
        dataSlice(nested, 0, 4) === COMPLETE_POSTING_SELECTOR) ||
      decodePoolCall(what, nested) !== null
    ) {
      throw new AdaptorError(
        `${what} is a bundle whose bound calls reach the pool again, so the fee pairs with the last of them; name its bound hash and pairing key explicitly`,
      );
    }
  }
  const first = decoded.statements[0]!;
  return {
    target: getAddress(target),
    call: data,
    boundHash: BigInt(first.publicInputs[BOUND_PARAMS_HASH_WORD]!),
    key: BigInt(first.publicInputs[first.layout.pairingKey]!),
  };
}

const TREE_DEPTH = 32n;
const TREE_HASH_GAS = 24_000n;

/**
 * Tree work the pool may add to one action above a traced frame. An action that inserts leaves at i and i + 1 and
 * then saves a checkpoint hashes once per trailing one of each index and once per set bit of the new count above its
 * lowest, popcount(i) + 1 Poseidon2 hash_3 calls in all, and a checkpoint writes its root. Without `leafCount` the
 * allowance holds at every leaf index (33 hashes). With the pool's leaf count at the quote it holds while the tree
 * has fewer than 2^(bit length of `leafCount` + 1) leaves, so until the tree has at least doubled.
 */
export function howlTreeAllowanceGas(leafCount?: bigint): bigint {
  let bits = TREE_DEPTH;
  if (leafCount !== undefined) {
    if (leafCount < 1n || leafCount >= 1n << TREE_DEPTH) {
      throw new AdaptorError(
        `leaf count ${leafCount} is outside the pool tree (1..${(1n << TREE_DEPTH) - 1n}); read getNextLeafIndex() again`,
      );
    }
    const doubled = BigInt(leafCount.toString(2).length) + 1n;
    if (doubled < bits) bits = doubled;
  }
  return (bits + 1n) * TREE_HASH_GAS + CHECKPOINT_BASE_GAS;
}

/** Whether a tree of `leafCount` leaves is past what `howlTreeAllowanceGas(quoted)` covers: a payment sized for `quoted`
 *  may then run out of gas, which reverts uncharged, and needs a new quote. */
export function howlTreeOutgrew(quoted: bigint, leafCount: bigint): boolean {
  return leafCount >= 1n << (BigInt(quoted.toString(2).length) + 1n);
}

/** A payment that runs out of gas reverts uncharged; an action that runs out of gas is charged. */
const PAYMENT_MARGIN_BPS = 1_000n;
const ACTION_MARGIN_BPS = 2_000n;

/**
 * Sizes and gas of the pool's proofs as its deployed verifiers accept them. Trace again whenever a verifier, the
 * pool or the payment adapter is replaced: a larger proof fails the payment-data bound, a costlier frame makes a
 * payment revert, and a paid withdraw action that runs out of gas is still charged.
 */
export interface HowlPaymentProfile {
  /** Exact byte length of one proof accepted by the deployed verifiers. */
  readonly proofBytes: number;
  /** Highest traced `HowlPaymentAdapter.pay` frame without the frame of its paired action. */
  readonly payFrameGas: bigint;
  /** Highest traced frame of the paired action, by the entrypoint it calls. */
  readonly pairedFrameGas: Readonly<Record<string, bigint>>;
  /** Highest traced DarkPool withdraw frame; the paired figure for `withdraw` and the pull of a bundle. */
  readonly withdrawFrameGas: bigint;
}

const sighash = (iface: Interface, name: string): string =>
  iface.getFunction(name)!.format("sighash");

const WITHDRAW_FRAME_GAS = 500_000n;

/**
 * A Groth16 proof is A (128) + B (256) + C (128) bytes in the EIP-2537 encoding. Frames are rounded up from the
 * highest traced on a local pool with the generated Groth16 verifiers, at leaf counts 3 to 27 with no checkpoint due
 * (the tree allowance covers one): pay without its paired action 593,554; withdraw 471,322; transfer 544,005;
 * split 473,498; join 421,042. The contracts' test suite traces them again and fails when one passes its figure.
 */
export const HOWL_PAYMENT_PROFILE: HowlPaymentProfile = {
  proofBytes: 512,
  payFrameGas: 615_000n,
  withdrawFrameGas: WITHDRAW_FRAME_GAS,
  pairedFrameGas: {
    [sighash(DARK_POOL_INTERFACE, "withdraw")]: WITHDRAW_FRAME_GAS,
    [sighash(DARK_POOL_INTERFACE, "privateTransfer")]: 565_000n,
    [sighash(DARK_POOL_INTERFACE, "split")]: 492_000n,
    [sighash(DARK_POOL_INTERFACE, "join")]: 438_000n,
  },
};

function withMargin(gas: bigint, marginBps: bigint): bigint {
  return (gas * (BASIS_POINTS + marginBps) + BASIS_POINTS - 1n) / BASIS_POINTS;
}

function positiveGas(what: string, gas: bigint): bigint {
  if (gas <= 0n) throw new AdaptorError(`${what} must be positive, got ${gas}`);
  return gas;
}

/** The traced frame of `call` as a paired action, when the profile holds one for its entrypoint. */
export function howlPairedFrameGas(
  profile: HowlPaymentProfile,
  call: string,
): bigint {
  const data = hexlify(call);
  const entrypoint =
    dataLength(data) < 4
      ? undefined
      : POOL_ENTRYPOINTS.get(dataSlice(data, 0, 4));
  const gas =
    entrypoint === undefined
      ? undefined
      : profile.pairedFrameGas[entrypoint.signature];
  if (gas === undefined) {
    throw new AdaptorError(
      `no traced frame for the paired action ${entrypoint?.signature ?? "with an unknown selector"}; pass its gas explicitly`,
    );
  }
  return gas;
}

/**
 * `paymentGasLimit` for a Howl fee whose paired action's frame takes up to `pairedFrameGas`: the paired action and
 * the fee withdraw each get the tree allowance, at every leaf index of the pool tree or, with `leafCount`, as
 * `howlTreeAllowanceGas` bounds it. The exit prices its fee on this limit, and a payment that outgrows it reverts
 * uncharged.
 */
export function howlPaymentGasLimit(
  profile: HowlPaymentProfile,
  pairedFrameGas: bigint,
  leafCount?: bigint,
): bigint {
  return withMargin(
    positiveGas("Howl pay frame gas", profile.payFrameGas) +
      positiveGas("Howl paired action frame gas", pairedFrameGas) +
      2n * howlTreeAllowanceGas(leafCount),
    PAYMENT_MARGIN_BPS,
  );
}

/** `actionGasLimit` for a DarkPool withdraw as the paid action, valid at every leaf index of the pool tree. */
export function howlWithdrawActionGasLimit(
  profile: HowlPaymentProfile,
): bigint {
  return withMargin(
    positiveGas("Howl withdraw frame gas", profile.withdrawFrameGas) +
      howlTreeAllowanceGas(),
    ACTION_MARGIN_BPS,
  );
}

export const HOWL_WITHDRAW_ACTION_GAS_LIMIT =
  howlWithdrawActionGasLimit(HOWL_PAYMENT_PROFILE);

function paymentTuple(
  paired: PairedAction,
  proof: string,
  publicInputs: readonly string[],
  ctx: BoundContext,
) {
  return [
    paired.target,
    paired.call,
    paired.boundHash,
    paired.key,
    proof,
    publicInputs,
    contextTuple("Howl fee withdraw", ctx),
  ];
}

/** Bytes of the ABI-encoded `Payment` whose paired call is `pairedCallBytes` long and whose proof is `proofBytes`. */
export function howlPaymentDataLength(
  pairedCallBytes: number,
  proofBytes: number,
): number {
  for (const [what, bytes] of [
    ["paired call size", pairedCallBytes],
    ["withdraw proof size", proofBytes],
  ] as const) {
    if (!Number.isSafeInteger(bytes) || bytes <= 0) {
      throw new AdaptorError(
        `Howl ${what} must be a positive integer, got ${bytes}`,
      );
    }
  }
  return dataLength(
    AbiCoder.defaultAbiCoder().encode(
      [HOWL_PAYMENT_TUPLE],
      [
        paymentTuple(
          {
            target: ZeroAddress,
            call: hexlify(new Uint8Array(pairedCallBytes)),
            boundHash: 0n,
            key: 0n,
          },
          hexlify(new Uint8Array(proofBytes)),
          Array.from({ length: WITHDRAW_WORDS.length }, () => ZERO_BYTES32),
          { submitter: ZeroAddress, expiry: 0n, record: [0n, 0n] },
        ),
      ],
    ),
  );
}

/** The chain, pool and adapter one fee is proven for. */
export interface HowlPaymentDomain {
  readonly chainId: bigint;
  readonly pool: string;
  readonly adapter: string;
}

export interface BuiltHowlPayment {
  /** The fee note's nullifier; it reaches the chain only when the fee settles. */
  readonly nullifier: string;
  readonly feeAsset: string;
  readonly amount: bigint;
  /** `HowlPaymentAdapter.feeIntent` of the paired action and the execution id. */
  readonly intentHash: string;
  readonly paymentData: string;
}

/** The ERC-20 of this chain an asset id names, as `NoteLib.localToken` decodes it. */
function localToken(assetId: bigint, chainId: bigint): string {
  const token = assetId & ((1n << ADDRESS_BITS) - 1n);
  const assetChain = (assetId >> ADDRESS_BITS) & ((1n << CHAIN_ID_BITS) - 1n);
  const kind = assetId >> (ADDRESS_BITS + CHAIN_ID_BITS);
  if (kind !== 0n || assetChain !== chainId || token === 0n) {
    throw new AdaptorError(
      `Howl payment fee asset id 0x${assetId.toString(16)} is not an ERC-20 of chain ${chainId}`,
    );
  }
  return getAddress(`0x${token.toString(16).padStart(40, "0")}`);
}

/**
 * The payment data `HowlPaymentAdapter.pay` takes for `executionId`: the paired action and the fee withdraw. Runs
 * the adapter's checks of the fee statement first: it has 18 words, pays the adapter a positive amount of an ERC-20
 * of this chain, and its bound hash is the fee action over `feeIntent(paired, executionId)` under the proof's
 * context. The quoted asset and amount are compared by the payment source; the adapter's refusal of a paired target
 * without code or equal to the EntryPoint is left to the preflight.
 */
export function buildHowlPayment(
  executionId: string,
  domain: HowlPaymentDomain,
  paired: PairedAction,
  fee: BoundProof,
): BuiltHowlPayment {
  if (!isHexString(executionId, 32)) {
    throw new AdaptorError(
      "Howl payment execution ID must be exactly 32 bytes",
    );
  }
  const adapter = getAddress(domain.adapter);
  const inputs = statementWords(
    "Howl payment withdraw",
    fee.publicInputs,
    WITHDRAW_WORDS,
  );
  if (BigInt(inputs[WITHDRAW_WORDS.recipient]!) !== BigInt(adapter)) {
    throw new AdaptorError(
      "Howl payment withdraw recipient is not the payment adapter",
    );
  }
  const nullifier = inputs[WITHDRAW_WORDS.nullifier]!;
  if (nullifier.toLowerCase() === ZERO_BYTES32) {
    throw new AdaptorError("Howl payment withdraw has a zero nullifier");
  }
  const amount = BigInt(inputs[WITHDRAW_WORDS.value]!);
  if (amount === 0n) {
    throw new AdaptorError("Howl payment withdraw amount must be positive");
  }
  const feeAsset = localToken(
    BigInt(inputs[WITHDRAW_WORDS.assetId]!),
    domain.chainId,
  );
  let intentHash: string;
  try {
    intentHash = feeIntentHash(paired.boundHash, paired.key, executionId);
  } catch (cause) {
    throw new AdaptorError(
      `Howl payment paired action cannot be bound: ${cause instanceof Error ? cause.message : String(cause)}`,
    );
  }
  const expected = withdrawBoundHash(
    domain,
    fee.context,
    feeActionParams(adapter, intentHash),
  );
  const proven = BigInt(inputs[BOUND_PARAMS_HASH_WORD]!);
  if (proven !== expected) {
    throw new AdaptorError(
      `Howl payment withdraw is not bound to this execution and paired action: its bound hash is 0x${proven.toString(16)}, the adapter expects 0x${expected.toString(16)}`,
    );
  }
  return {
    nullifier,
    feeAsset,
    amount,
    intentHash,
    paymentData: AbiCoder.defaultAbiCoder().encode(
      [HOWL_PAYMENT_TUPLE],
      [
        paymentTuple(
          { ...paired, target: getAddress(paired.target) },
          hexlify(fee.proof),
          inputs,
          fee.context,
        ),
      ],
    ),
  };
}

export interface DecodedHowlPayment {
  readonly paired: PairedAction;
  readonly fee: {
    readonly proof: string;
    readonly publicInputs: readonly string[];
    readonly context: BoundContext;
  };
}

/** The `Payment` inside payment data, as `HowlPaymentAdapter.pay` decodes it. */
export function decodeHowlPayment(paymentData: string): DecodedHowlPayment {
  let p: Result;
  try {
    [p] = AbiCoder.defaultAbiCoder().decode(
      [HOWL_PAYMENT_TUPLE],
      paymentData,
    ) as unknown as [Result];
  } catch {
    throw new AdaptorError("Howl payment data does not decode as a Payment");
  }
  const ctx = p[6] as Result;
  const record = ctx[2] as Result;
  return {
    paired: {
      target: p[0] as string,
      call: p[1] as string,
      boundHash: p[2] as bigint,
      key: p[3] as bigint,
    },
    fee: {
      proof: p[4] as string,
      publicInputs: [...(p[5] as string[])],
      context: {
        submitter: ctx[0] as string,
        expiry: ctx[1] as bigint,
        record: [record[0] as bigint, record[1] as bigint],
      },
    },
  };
}

/** Structurally a nox-client `PaidPaymentSource`: one fee note pays one paid execution and its paired action. */
export interface HowlPaymentSource {
  readonly adapter: string;
  readonly feeAsset: string;
  readonly paymentId: Uint8Array;
  readonly gasLimit: bigint;
  readonly paymentDataLength: number;
  checkAction(action: { readonly data: Uint8Array }): void;
  buildPaymentData(args: {
    readonly executionId: Uint8Array;
    readonly amount: bigint;
    readonly feeAsset: string;
  }): Promise<Uint8Array>;
}

/** What the wallet proves for one fee: `assembleFeeWithdraw` takes exactly these. */
export interface HowlFeeRequest {
  readonly amount: bigint;
  readonly adapter: string;
  readonly paired: {
    readonly boundHash: bigint;
    readonly key: bigint;
    readonly paymentId: string;
    /** Every nullifier the paired call makes the pool spend, as read from its calldata. */
    readonly spends: readonly bigint[];
  };
}

export interface HowlPaymentSourceArgs extends HowlPaymentDomain {
  readonly feeAsset: string;
  readonly feeNoteNullifier: string;
  readonly feeNoteValue: bigint;
  /**
   * The action the fee pays for, proven before the quote and never sent by the wallet itself. The adapter is the
   * pool's caller for it, so its bound context names the adapter or anyone as submitter.
   */
  readonly paired: PairedAction;
  /** Proves the fee withdraw of `amount` from the fee note to the adapter, bound to the paired action. */
  readonly proveFeeWithdraw: (fee: HowlFeeRequest) => Promise<BoundProof>;
  /** The traced frame of the paired action; read from the profile by its entrypoint when omitted. */
  readonly pairedFrameGas?: bigint;
  /**
   * The pool's leaf count when the quote is requested. With it the gas limit, and so the fee, carries the tree
   * allowance of a tree up to twice that size instead of a full one.
   */
  readonly leafCount?: bigint;
  readonly gasLimit?: bigint;
  /** Overrides the size and gas profile of the deployed verifiers. */
  readonly profile?: HowlPaymentProfile;
}

/**
 * A fresh random payment id. The quote carries it to exits and RPCs before the fee settles, so it must not be
 * the fee note's nullifier; the quote's EIP-712 execution id binds it, and the fee withdraw intent binds that.
 */
function freshPaymentId(): Uint8Array {
  const id = new Uint8Array(32);
  globalThis.crypto.getRandomValues(id);
  if (id.every((b) => b === 0)) {
    throw new AdaptorError(
      "Howl payment id drew 32 zero bytes; the platform random source is not random",
    );
  }
  return id;
}

function assertSparesNotes(
  what: string,
  data: string,
  held: ReadonlyMap<string, string>,
  consequence: string,
): void {
  for (const spend of spentNullifiers(what, data, 0)) {
    const holder = held.get(spend.nullifier);
    if (holder !== undefined) {
      throw new AdaptorError(
        `${what} spends ${holder} through ${spend.signature} (public input ${spend.word}): ${consequence}`,
      );
    }
  }
}

/**
 * Pays an exit from a fee note through `HowlPaymentAdapter`, together with the paired action the adapter runs first.
 * The EntryPoint's own action runs after the payment; `howlCheckpointAction` is one that always succeeds.
 */
export function howlPaymentSource(
  args: HowlPaymentSourceArgs,
): HowlPaymentSource {
  const domain: HowlPaymentDomain = {
    chainId: args.chainId,
    pool: getAddress(args.pool),
    adapter: getAddress(args.adapter),
  };
  const feeAsset = getAddress(args.feeAsset);
  if (
    !isHexString(args.feeNoteNullifier, 32) ||
    args.feeNoteNullifier.toLowerCase() === ZERO_BYTES32
  ) {
    throw new AdaptorError(
      "Howl fee note nullifier must be a non-zero 32-byte value",
    );
  }
  const feeNoteNullifier = args.feeNoteNullifier.toLowerCase();
  if (args.feeNoteValue <= 0n) {
    throw new AdaptorError("Howl fee note value must be positive");
  }
  const paired: PairedAction = {
    ...args.paired,
    target: getAddress(args.paired.target),
    call: hexlify(args.paired.call),
  };
  if (
    paired.target === domain.adapter ||
    paired.target === feeAsset ||
    paired.target === ZeroAddress
  ) {
    throw new AdaptorError(
      `Howl paired action targets ${paired.target}, which the payment adapter refuses: send it to the pool or to an adaptor that calls it`,
    );
  }
  if (paired.target === domain.pool) {
    const submitter = decodePoolCall("Paired action", paired.call)
      ?.statements[0]?.submitter;
    if (
      submitter !== undefined &&
      getAddress(submitter) !== domain.adapter &&
      getAddress(submitter) !== ZeroAddress
    ) {
      throw new AdaptorError(
        `Howl paired action is bound to the submitter ${getAddress(submitter)}, but the payment adapter ${domain.adapter} is the pool's caller for it: prove it for the adapter or for anyone`,
      );
    }
  }
  const feeNote = new Map([[feeNoteNullifier, "the fee note"]]);
  const assertPairedSparesFeeNote = (): void =>
    assertSparesNotes(
      "Paired action",
      paired.call,
      feeNote,
      "the fee withdraw runs right after it, so the payment would revert",
    );
  const pairedNotes = new Map(feeNote);
  const pairedSpends = spentNullifiers("Paired action", paired.call, 0);
  for (const spend of pairedSpends) {
    pairedNotes.set(spend.nullifier, "a note of the paired action");
  }
  const profile = args.profile ?? HOWL_PAYMENT_PROFILE;
  const paymentDataLength = howlPaymentDataLength(
    dataLength(paired.call),
    profile.proofBytes,
  );
  const gasLimit =
    args.gasLimit ??
    howlPaymentGasLimit(
      profile,
      args.pairedFrameGas ?? howlPairedFrameGas(profile, paired.call),
      args.leafCount,
    );
  if (gasLimit <= 0n) {
    throw new AdaptorError("Howl payment gas limit must be positive");
  }

  return {
    adapter: domain.adapter,
    feeAsset,
    paymentId: freshPaymentId(),
    gasLimit,
    paymentDataLength,
    checkAction(action) {
      assertPairedSparesFeeNote();
      assertSparesNotes(
        "Paid action",
        hexlify(action.data),
        pairedNotes,
        "the payment runs first, so the action would fail after the fee is paid",
      );
    },
    async buildPaymentData({ executionId, amount, feeAsset: quotedAsset }) {
      if (getAddress(quotedAsset) !== feeAsset) {
        throw new AdaptorError(
          `Quoted fee asset ${quotedAsset} is not the fee note asset ${feeAsset}`,
        );
      }
      if (amount > args.feeNoteValue) {
        throw new AdaptorError(
          `Quoted fee ${amount} exceeds the fee note value ${args.feeNoteValue}`,
        );
      }
      assertPairedSparesFeeNote();
      const execution = hexlify(executionId);
      const proof = await args.proveFeeWithdraw({
        amount,
        adapter: domain.adapter,
        paired: {
          boundHash: paired.boundHash,
          key: paired.key,
          paymentId: execution,
          spends: pairedSpends.map((spend) => BigInt(spend.nullifier)),
        },
      });
      const payment = buildHowlPayment(execution, domain, paired, proof);
      if (payment.nullifier.toLowerCase() !== feeNoteNullifier) {
        throw new AdaptorError(
          "Fee withdraw proof spends a different note than this payment source's fee note",
        );
      }
      if (payment.amount !== amount) {
        throw new AdaptorError(
          `Fee withdraw proof pays ${payment.amount}, quoted fee is ${amount}`,
        );
      }
      if (payment.feeAsset !== feeAsset) {
        throw new AdaptorError(
          `Fee withdraw proof pays in ${payment.feeAsset}, quoted fee asset is ${feeAsset}`,
        );
      }
      const paymentData = getBytes(payment.paymentData);
      if (paymentData.length > paymentDataLength) {
        throw new AdaptorError(
          `Fee withdraw payment data is ${paymentData.length} bytes, above the declared ${paymentDataLength}: the payment profile does not match the deployed verifier`,
        );
      }
      return paymentData;
    },
  };
}
