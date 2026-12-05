// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {IDarkPool} from "../interfaces/IDarkPool.sol";
import {IWithdrawRecipient} from "../interfaces/IWithdrawRecipient.sol";
import {NoteLib} from "../libraries/NoteLib.sol";
import {CIRCUIT_WITHDRAW} from "../libraries/CircuitIds.sol";

/// @notice The pool's relayer-fee entrypoint the adapter pulls through.
interface IDarkPoolFee {
    function withdrawFee(
        bytes calldata proof,
        bytes32[] calldata publicInputs,
        IDarkPool.BoundContext calldata ctx,
        bytes32 paymentId
    ) external;
}

/**
 * @title HowlPaymentAdapter
 * @notice Pays one exact Nox fee from a Howl fee withdraw, and only together with the action the fee pays for. Inside
 *         EntryPoint's payment step it first runs the paired action (`pairedTarget.call(pairedCall)`, which must make
 *         the pool run the action whose bound hash and pairing key the fee names), then pulls the fee through the
 *         pool's `withdrawFee`. A relayer therefore cannot take the fee and drop the action, and cannot pair the fee
 *         with an action of its own: the fee proof commits to the paired action's bound hash and its first input
 *         nullifier (a deposit: its output leaf).
 * @dev Reads the 18-word withdraw statement: [0] bound_params_hash, [6] recipient, [7] value, [8] nullifier,
 *      [10] asset_id. The pool checks the pairing too (it pays a fee only right after the action it names); the checks
 *      here reject a mismatched payment before any proof is verified.
 */
contract HowlPaymentAdapter is IWithdrawRecipient, ReentrancyGuard {
    using SafeERC20 for IERC20;

    uint256 public constant WITHDRAW_INPUTS = 18;

    address public immutable DARK_POOL;
    address public immutable ENTRY_POINT;

    bytes32 public expectedNullifier;
    uint256 public expectedIntent;
    bool public pulling;

    /// @param pairedTarget the contract the paired action is sent to (the pool, or an adaptor that calls it)
    /// @param pairedCall the paired action's calldata
    /// @param pairedBoundHash the paired action's bound_params_hash, as its proof carries it
    /// @param pairedKey the paired action's first input nullifier, or a deposit's output leaf
    /// @param proof the fee withdraw's proof
    /// @param publicInputs the fee withdraw's statement
    /// @param ctx the fee withdraw's bound context
    struct Payment {
        address pairedTarget;
        bytes pairedCall;
        uint256 pairedBoundHash;
        uint256 pairedKey;
        bytes proof;
        bytes32[] publicInputs;
        IDarkPool.BoundContext ctx;
    }

    error ZeroAddress();
    error DependencyHasNoCode(address dependency);
    error NotEntryPoint();
    error NotDarkPool();
    error InvalidInputsLength();
    error NullifierMismatch();
    error RecipientMismatch();
    error IntentMismatch();
    error FeeAssetMismatch();
    error FeeAmountMismatch();
    error FeeBoundMismatch(uint256 expected, uint256 proven);
    error InvalidPairedTarget(address target);
    error PairedActionFailed(bytes reason);
    error PairedActionMovedFeeAsset();
    error NoPullInProgress();
    error IncorrectWithdrawalAmount(uint256 expected, uint256 received);
    error ResidualBalance();

    constructor(address darkPool, address entryPoint) {
        if (darkPool == address(0) || entryPoint == address(0))
            revert ZeroAddress();
        if (darkPool.code.length == 0) revert DependencyHasNoCode(darkPool);
        if (entryPoint.code.length == 0) revert DependencyHasNoCode(entryPoint);
        DARK_POOL = darkPool;
        ENTRY_POINT = entryPoint;
    }

    /// @notice The intent a fee proof for this execution commits to: the fee intent over the paired action's bound
    ///         hash and pairing key, with the Nox execution id as the payment id.
    function feeIntent(
        uint256 pairedBoundHash,
        uint256 pairedKey,
        bytes32 executionId
    ) public pure returns (bytes32) {
        return NoteLib.feeIntentHash(pairedBoundHash, pairedKey, executionId);
    }

    /// @notice The bound_params_hash a fee proof paying this adapter for `intent` must carry under `ctx`.
    function feeBoundHash(
        bytes32 intent,
        IDarkPool.BoundContext memory ctx
    ) public view returns (uint256) {
        return
            NoteLib.boundParamsHashFor(
                block.chainid,
                DARK_POOL,
                CIRCUIT_WITHDRAW,
                ctx.submitter,
                ctx.expiry,
                NoteLib.feeActionParams(address(this), intent),
                NoteLib.dataHash(ctx.record[0], ctx.record[1], new uint256[](0))
            );
    }

    /// @notice Run the paired action, then pull the exact quoted fee from the fee withdraw and forward it to
    ///         EntryPoint.
    /// @dev `executionId` is the fee intent's payment id: the quote's EIP-712 hash covers the payment id, the action
    ///      and the fees, so a fee proof pays for one quote only. `paymentData` is abi.encode(Payment).
    function pay(
        bytes32 executionId,
        bytes32,
        address feeAsset,
        uint256 amount,
        bytes calldata paymentData
    ) external nonReentrant {
        if (msg.sender != ENTRY_POINT) revert NotEntryPoint();
        Payment memory p = abi.decode(paymentData, (Payment));
        bytes32 intent = _checkPayment(p, executionId, feeAsset, amount);

        IERC20 token = IERC20(feeAsset);
        uint256 startingBalance = token.balanceOf(address(this));
        _runPairedAction(p.pairedTarget, p.pairedCall, feeAsset);
        if (token.balanceOf(address(this)) != startingBalance)
            revert PairedActionMovedFeeAsset();

        pulling = true;
        expectedNullifier = p.publicInputs[8];
        expectedIntent = uint256(intent);
        IDarkPoolFee(DARK_POOL).withdrawFee(
            p.proof,
            p.publicInputs,
            p.ctx,
            executionId
        );
        pulling = false;
        expectedNullifier = bytes32(0);
        expectedIntent = 0;

        uint256 received = token.balanceOf(address(this)) - startingBalance;
        if (received != amount)
            revert IncorrectWithdrawalAmount(amount, received);
        token.safeTransfer(ENTRY_POINT, amount);
        if (token.balanceOf(address(this)) != startingBalance)
            revert ResidualBalance();
    }

    /// @dev The fee statement pays this adapter `amount` of `feeAsset`, and its bound hash is the one a fee for this
    ///      execution and this paired action carries. Returns the fee intent.
    function _checkPayment(
        Payment memory p,
        bytes32 executionId,
        address feeAsset,
        uint256 amount
    ) private view returns (bytes32 intent) {
        bytes32[] memory pi = p.publicInputs;
        if (pi.length != WITHDRAW_INPUTS) revert InvalidInputsLength();
        if (uint256(pi[6]) != uint256(uint160(address(this))))
            revert RecipientMismatch();
        if (NoteLib.localToken(uint256(pi[10])) != feeAsset)
            revert FeeAssetMismatch();
        if (uint256(pi[7]) != amount) revert FeeAmountMismatch();
        intent = feeIntent(p.pairedBoundHash, p.pairedKey, executionId);
        uint256 bound = feeBoundHash(intent, p.ctx);
        if (bound != uint256(pi[0]))
            revert FeeBoundMismatch(bound, uint256(pi[0]));
    }

    /// @notice Affirm only the fee withdraw this adapter's running `pay` initiated, for the intent it paired.
    function acceptWithdraw(
        bytes32 nullifier,
        uint256 intentHash
    ) external view returns (bytes4) {
        if (msg.sender != DARK_POOL) revert NotDarkPool();
        if (!pulling) revert NoPullInProgress();
        if (nullifier != expectedNullifier) revert NullifierMismatch();
        if (intentHash != expectedIntent) revert IntentMismatch();
        return IWithdrawRecipient.acceptWithdraw.selector;
    }

    /// @dev The paired action may not target this adapter, EntryPoint or the fee token: none of them runs a pool
    ///      action, and a call to the fee token could hand this adapter's incoming fee to someone else.
    function _runPairedAction(
        address target,
        bytes memory data,
        address feeAsset
    ) private {
        if (
            target == address(this) ||
            target == ENTRY_POINT ||
            target == feeAsset ||
            target.code.length == 0
        ) revert InvalidPairedTarget(target);
        (bool ok, bytes memory reason) = target.call(data);
        if (!ok) revert PairedActionFailed(reason);
    }
}
