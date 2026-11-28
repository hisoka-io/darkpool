// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

import {IDarkPoolSettlement} from "../interfaces/IDarkPoolSettlement.sol";
import {IDarkPoolNullifiers} from "../kage/KageSettlement.sol";

/**
 * @title OrderFillSettlement
 * @notice Experimental DarkPool settlement module for order notes: forwards one order_fill proof, which spends a
 *         resting order and the taker's note and mints the maker's payback, the remainder order and the taker's
 *         two notes. The order's terms, checked inside the proof, are the only authority, so there is no solver
 *         signature and anyone may submit.
 * @dev Stateless and immutable. Registered with layout k = 2, m = 4, e = 0 and maxPast = 0, so a fill lands no
 *      later than the proof's timestamp, which the circuit holds below the order's expiry. Both nullifiers are
 *      read before forwarding, so a fill that lost the race for the order reverts before DarkPool pays for
 *      proof verification; DarkPool's own nullifier check still guards the spend.
 */
contract OrderFillSettlement {
    uint256 private constant ORDER_NULLIFIER = 3;
    uint256 private constant TAKER_NULLIFIER = 4;

    IDarkPoolSettlement public immutable DARK_POOL;

    /// @notice An order version was filled; the maker and the order book follow the order by this nullifier.
    event OrderFilled(bytes32 indexed orderNullifier, bytes32 takerNullifier);

    error ZeroAddress();
    error PoolHasNoCode();
    error NoteAlreadySpent(bytes32 nullifier);

    constructor(IDarkPoolSettlement pool) {
        if (address(pool) == address(0)) revert ZeroAddress();
        if (address(pool).code.length == 0) revert PoolHasNoCode();
        DARK_POOL = pool;
    }

    /// @notice Settle one fill. `publicInputs` is the 42-word order_fill vector.
    function fill(
        bytes calldata proof,
        bytes32[] calldata publicInputs
    ) external {
        // A vector too short to hold both nullifiers is left to DarkPool's typed length check.
        if (publicInputs.length > TAKER_NULLIFIER) {
            _requireUnspent(publicInputs[ORDER_NULLIFIER]);
            _requireUnspent(publicInputs[TAKER_NULLIFIER]);
        }
        DARK_POOL.settle(proof, publicInputs);
        emit OrderFilled(
            publicInputs[ORDER_NULLIFIER],
            publicInputs[TAKER_NULLIFIER]
        );
    }

    function _requireUnspent(bytes32 nullifier) private view {
        if (IDarkPoolNullifiers(address(DARK_POOL)).isNullifierSpent(nullifier))
            revert NoteAlreadySpent(nullifier);
    }
}
