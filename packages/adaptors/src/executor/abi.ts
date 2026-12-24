import { Interface } from "ethers";

/**
 * The calls this package encodes or decodes, as the contracts in evm-contracts declare them. The contracts' own test
 * suite compares every fragment here with the compiled ABI, so a changed signature fails there.
 */
const BOUND_CONTEXT =
  "tuple(address submitter, uint64 expiry, uint256[2] record)";

/** Field order MUST match the Solidity `BundleExecutor.BundleCall` struct, or the intent hash diverges. */
export const BUNDLE_CALL_TUPLE =
  "tuple(address target, bytes data, uint256 value, bool requireSuccess, address approveToken, uint256 approveAmount, uint256 gasLimit, uint256 returnDataLimit)[]";

const POSTING = `tuple(bytes proof, bytes32[] publicInputs, ${BOUND_CONTEXT} ctx)`;
const PAIR_SIDE = "tuple(bytes proof, bytes32[] publicInputs)";
const SWAP_SIDE =
  "tuple(bytes proof, bytes32[] publicInputs, uint64 expiry, uint256[2] record)";

export const DARK_POOL_INTERFACE = new Interface([
  `function deposit(bytes proof, bytes32[] publicInputs, ${BOUND_CONTEXT} ctx)`,
  `function withdraw(bytes proof, bytes32[] publicInputs, ${BOUND_CONTEXT} ctx, bytes32 intentHash)`,
  `function withdrawFee(bytes proof, bytes32[] publicInputs, ${BOUND_CONTEXT} ctx, bytes32 paymentId)`,
  `function withdrawToAdaptor(bytes proof, bytes32[] publicInputs, ${BOUND_CONTEXT} ctx, tuple(bytes data, tuple(uint256 core, uint256 assetId, uint256 minValue)[] cores, address refund, uint64 expiry) completion, ${POSTING}[] postings)`,
  `function privateTransfer(bytes proof, bytes32[] publicInputs, ${BOUND_CONTEXT} ctx)`,
  `function join(bytes proof, bytes32[] publicInputs, ${BOUND_CONTEXT} ctx)`,
  `function split(bytes proof, bytes32[] publicInputs, ${BOUND_CONTEXT} ctx)`,
  "function settle(bytes proof, bytes32[] publicInputs)",
  `function completePosting(tuple(uint256 core, uint256 assetId, uint256 minValue, address refundTo, uint64 expiry) terms, uint256 value, ${POSTING} posting)`,
  `function settlePair(${PAIR_SIDE} a, ${PAIR_SIDE} b)`,
  "function checkpoint()",
]);

export const BUNDLE_EXECUTOR_INTERFACE = new Interface([
  `function execute(bytes proof, bytes32[] publicInputs, ${BOUND_CONTEXT} ctx, ${BUNDLE_CALL_TUPLE} boundCalls, uint256 deadline, address[] trackedAssets, address[] recipients)`,
]);

export const WETH_ROUTER_INTERFACE = new Interface([
  `function depositETH(bytes proof, bytes32[] publicInputs, ${BOUND_CONTEXT} ctx) payable`,
  `function withdrawETH(bytes proof, bytes32[] publicInputs, ${BOUND_CONTEXT} ctx, address payee)`,
]);

export const KAGE_SETTLEMENT_INTERFACE = new Interface([
  `function settleSwap(${SWAP_SIDE} taker, ${SWAP_SIDE} maker)`,
]);

export const REWARD_POOL_INTERFACE = new Interface([
  "function depositRewards(address asset, uint256 amount)",
]);

/** `HowlPaymentAdapter.Payment`, the payment data `pay` decodes. */
export const HOWL_PAYMENT_TUPLE = `tuple(address pairedTarget, bytes pairedCall, uint256 pairedBoundHash, uint256 pairedKey, bytes proof, bytes32[] publicInputs, ${BOUND_CONTEXT} ctx)`;
