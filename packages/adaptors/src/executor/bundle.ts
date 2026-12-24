import { Fr } from "@hisoka/wallets";
import { withdrawActionParams } from "@hisoka/wallets/note";
import { BOUND_PARAMS_HASH_WORD, WITHDRAW_WORDS } from "@hisoka/wallets/tx";
import { AbiCoder, dataLength, getAddress, keccak256, toBeHex } from "ethers";
import { AdaptorError } from "../errors.js";
import {
  BUNDLE_CALL_TUPLE,
  BUNDLE_EXECUTOR_INTERFACE,
  REWARD_POOL_INTERFACE,
} from "./abi.js";
import { BoundProof, BundleCall, BundleDomain, BuiltBundle } from "./types.js";
import { HOWL_WITHDRAW_ACTION_GAS_LIMIT } from "./howl-payment.js";
import {
  contextTuple,
  statementWords,
  withdrawBoundHash,
} from "./statement.js";

const BUNDLE_VERSION = 2n;

/** `BundleExecutor.POST_CALL_RESERVE_GAS`: gas the executor keeps back before forwarding a call. */
const POST_CALL_RESERVE_GAS = 60_000n;
/** Executor gas outside the pool withdraw, the bound calls and the tracked-asset checks. */
const BUNDLE_EXECUTE_OVERHEAD_GAS = 100_000n;
/** Executor gas per bound call outside the call's own limit, including the cold target access. */
const BUNDLE_CALL_OVERHEAD_GAS = 12_000n;
const BUNDLE_APPROVAL_GAS = 60_000n;
const BUNDLE_TRACKED_ASSET_GAS = 24_000n;
/** Memory cost of bound calldata is convex; this slope holds up to `BUNDLE_CALL_DATA_MAX_BYTES`. */
const BUNDLE_CALL_DATA_BYTE_GAS = 3n;
const BUNDLE_CALL_DATA_MAX_BYTES = 32_000n;

function callTuples(calls: readonly BundleCall[]) {
  return calls.map((c) => [
    c.target,
    c.data,
    c.value,
    c.requireSuccess,
    c.approveToken,
    c.approveAmount,
    c.gasLimit,
    c.returnDataLimit,
  ]);
}

function encodeBundle(
  domain: BundleDomain,
  boundCalls: readonly BundleCall[],
  deadline: bigint,
  trackedAssets: readonly string[],
  recipients: readonly string[],
): string {
  return AbiCoder.defaultAbiCoder().encode(
    [
      "uint256",
      "uint256",
      "address",
      "address",
      BUNDLE_CALL_TUPLE,
      "uint256",
      "address[]",
      "address[]",
    ],
    [
      BUNDLE_VERSION,
      domain.chainId,
      domain.executor,
      domain.darkPool,
      callTuples(boundCalls),
      deadline,
      trackedAssets,
      recipients,
    ],
  );
}

export function buildBundle(
  domain: BundleDomain,
  boundCalls: readonly BundleCall[],
  deadline: bigint,
  trackedAssets: readonly string[],
  recipients: readonly string[],
): BuiltBundle {
  const encodedBundle = encodeBundle(
    domain,
    boundCalls,
    deadline,
    trackedAssets,
    recipients,
  );
  const intentHash = new Fr(BigInt(keccak256(encodedBundle)) % Fr.MODULUS);
  return {
    intentHash,
    domain,
    boundCalls: [...boundCalls],
    deadline,
    trackedAssets: [...trackedAssets],
    recipients: [...recipients],
    encodedBundle,
  };
}

/**
 * Calldata for `BundleExecutor.execute`. The proof must be the plain withdraw to the executor whose intent is this
 * bundle: the executor hands the pool that intent, and the pool rebuilds the proof's bound hash from it.
 */
export function encodeBundleExecute(
  bundle: BuiltBundle,
  withdrawProof: BoundProof,
): string {
  const inputs = statementWords(
    "Bundle withdraw",
    withdrawProof.publicInputs,
    WITHDRAW_WORDS,
  );
  const executor = getAddress(bundle.domain.executor);
  if (BigInt(inputs[WITHDRAW_WORDS.recipient]!) !== BigInt(executor)) {
    throw new AdaptorError(
      "Bundle withdraw recipient is not the bundle executor",
    );
  }
  const expected = withdrawBoundHash(
    { chainId: bundle.domain.chainId, pool: bundle.domain.darkPool },
    withdrawProof.context,
    withdrawActionParams(executor, toBeHex(bundle.intentHash.toBigInt(), 32)),
  );
  if (BigInt(inputs[BOUND_PARAMS_HASH_WORD]!) !== expected) {
    throw new AdaptorError(
      "Bundle withdraw is not bound to this bundle under its context",
    );
  }
  return BUNDLE_EXECUTOR_INTERFACE.encodeFunctionData("execute", [
    withdrawProof.proof,
    inputs,
    contextTuple("Bundle withdraw", withdrawProof.context),
    callTuples(bundle.boundCalls),
    bundle.deadline,
    bundle.trackedAssets,
    bundle.recipients,
  ]);
}

/**
 * `actionGasLimit` for `BundleExecutor.execute` as a paid action. Each call is reserved the gas the executor
 * demands before forwarding it, so the result is an upper bound whatever the calls do within their limits.
 */
export function bundleActionGasLimit(bundle: BuiltBundle): bigint {
  let callGas = 0n;
  let callDataBytes = 0n;
  let approvals = 0n;
  for (const call of bundle.boundCalls) {
    callGas +=
      ((call.gasLimit + POST_CALL_RESERVE_GAS) * 64n + 62n) / 63n +
      BUNDLE_CALL_OVERHEAD_GAS;
    callDataBytes += BigInt(dataLength(call.data));
    if (call.approveAmount !== 0n) approvals += 1n;
  }
  if (callDataBytes > BUNDLE_CALL_DATA_MAX_BYTES) {
    throw new AdaptorError(
      `Bundle calldata of ${callDataBytes} bytes exceeds the ${BUNDLE_CALL_DATA_MAX_BYTES} bytes this gas bound covers`,
    );
  }
  return (
    HOWL_WITHDRAW_ACTION_GAS_LIMIT +
    BUNDLE_EXECUTE_OVERHEAD_GAS +
    callGas +
    approvals * BUNDLE_APPROVAL_GAS +
    BigInt(bundle.trackedAssets.length) * BUNDLE_TRACKED_ASSET_GAS +
    callDataBytes * BUNDLE_CALL_DATA_BYTE_GAS
  );
}

export function treasuryDepositCall(
  treasury: string,
  feeAsset: string,
  feeAmount: bigint,
  gasLimit: bigint,
): BundleCall {
  return {
    target: treasury,
    data: REWARD_POOL_INTERFACE.encodeFunctionData("depositRewards", [
      feeAsset,
      feeAmount,
    ]),
    value: 0n,
    requireSuccess: true,
    approveToken: feeAsset,
    approveAmount: feeAmount,
    gasLimit,
    returnDataLimit: 0n,
  };
}

export function buildFeePaymentBundle(
  domain: BundleDomain,
  feeAsset: string,
  feeAmount: bigint,
  treasury: string,
  deadline: bigint,
  feeCallGasLimit: bigint,
): BuiltBundle {
  return buildBundle(
    domain,
    [treasuryDepositCall(treasury, feeAsset, feeAmount, feeCallGasLimit)],
    deadline,
    [feeAsset],
    [],
  );
}

export interface SwapFeeBundleParams {
  readonly domain: BundleDomain;
  readonly router: string;
  readonly swapCalldata: string;
  readonly tokenIn: string;
  readonly amountIn: bigint;
  readonly tokenOut: string;
  readonly treasury: string;
  readonly feeAmount: bigint;
  readonly swapGasLimit: bigint;
  readonly feeCallGasLimit: bigint;
  /** MUST zero the remaining `tokenOut` or the residual assert reverts. */
  readonly distributionCalls?: readonly BundleCall[];
  readonly recipients: readonly string[];
  readonly deadline: bigint;
}

export function buildSwapFeeBundle(params: SwapFeeBundleParams): BuiltBundle {
  const swapCall: BundleCall = {
    target: params.router,
    data: params.swapCalldata,
    value: 0n,
    requireSuccess: true,
    approveToken: params.tokenIn,
    approveAmount: params.amountIn,
    gasLimit: params.swapGasLimit,
    returnDataLimit: 32n,
  };
  const feeCall = treasuryDepositCall(
    params.treasury,
    params.tokenOut,
    params.feeAmount,
    params.feeCallGasLimit,
  );
  const boundCalls = [swapCall, feeCall, ...(params.distributionCalls ?? [])];
  return buildBundle(
    params.domain,
    boundCalls,
    params.deadline,
    [params.tokenIn, params.tokenOut],
    params.recipients,
  );
}
