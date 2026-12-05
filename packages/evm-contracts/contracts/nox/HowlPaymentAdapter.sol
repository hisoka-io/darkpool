// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {IDarkPool} from "../interfaces/IDarkPool.sol";
import {IWithdrawRecipient} from "../interfaces/IWithdrawRecipient.sol";
import {NoteLib} from "../libraries/NoteLib.sol";

/**
 * @title HowlPaymentAdapter
 * @notice Acquires one exact Nox fee from an independently authorized Howl withdraw.
 * @dev Pulls through `withdraw`; every binding checked here reads the 18-word withdraw public-input layout:
 *      [6] recipient, [7] value, [8] nullifier, [10] asset_id.
 */
contract HowlPaymentAdapter is IWithdrawRecipient, ReentrancyGuard {
    using SafeERC20 for IERC20;

    uint256 public constant BN254_P =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;
    uint256 public constant WITHDRAW_INPUTS = 18;

    address public immutable DARK_POOL;
    address public immutable ENTRY_POINT;

    bytes32 public expectedNullifier;
    uint256 public expectedIntent;
    bool public pulling;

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

    /// @notice Domain-separated reduction the fee withdraw binds as its intent hash.
    function paymentIntent(bytes32 executionId) public pure returns (uint256) {
        return
            uint256(
                keccak256(
                    abi.encodePacked("hisoka.nox.howl-payment", executionId)
                )
            ) % BN254_P;
    }

    /// @notice Pull the exact quoted fee from a withdraw and forward it to EntryPoint.
    /// @dev The payment id is the client's fresh random id, not the fee note's nullifier, so a quote names no note:
    ///      a quote that never executes reveals nothing, and an executed one reveals the nullifier only in
    ///      `paymentData` at settlement. It is bound through `executionId`: the quote's EIP-712 hash covers it,
    ///      and the withdraw intent binds `executionId`.
    function pay(
        bytes32 executionId,
        bytes32,
        address feeAsset,
        uint256 amount,
        bytes calldata paymentData
    ) external nonReentrant {
        if (msg.sender != ENTRY_POINT) revert NotEntryPoint();
        (
            bytes memory proof,
            bytes32[] memory publicInputs,
            IDarkPool.BoundContext memory ctx
        ) = abi.decode(paymentData, (bytes, bytes32[], IDarkPool.BoundContext));
        if (publicInputs.length != WITHDRAW_INPUTS)
            revert InvalidInputsLength();
        if (uint256(publicInputs[6]) != uint256(uint160(address(this))))
            revert RecipientMismatch();

        uint256 intent = paymentIntent(executionId);
        if (NoteLib.localToken(uint256(publicInputs[10])) != feeAsset)
            revert FeeAssetMismatch();
        if (uint256(publicInputs[7]) != amount) revert FeeAmountMismatch();

        IERC20 token = IERC20(feeAsset);
        uint256 startingBalance = token.balanceOf(address(this));
        pulling = true;
        expectedNullifier = publicInputs[8];
        expectedIntent = intent;
        IDarkPool(DARK_POOL).withdraw(
            proof,
            publicInputs,
            ctx,
            bytes32(intent)
        );
        pulling = false;
        expectedNullifier = bytes32(0);
        expectedIntent = 0;

        uint256 endingBalance = token.balanceOf(address(this));
        if (endingBalance < startingBalance)
            revert IncorrectWithdrawalAmount(amount, 0);
        uint256 received = endingBalance - startingBalance;
        if (received != amount)
            revert IncorrectWithdrawalAmount(amount, received);
        token.safeTransfer(ENTRY_POINT, amount);
        if (token.balanceOf(address(this)) != startingBalance)
            revert ResidualBalance();
    }

    /// @notice Affirm only the exact fee withdrawal currently initiated by EntryPoint.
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
}
