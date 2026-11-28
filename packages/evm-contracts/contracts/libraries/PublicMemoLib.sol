// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

import {DarkPool} from "../DarkPool.sol";
import {BabyJubJub} from "./BabyJubJub.sol";
import {Poseidon2} from "../Poseidon/Poseidon2.sol";
import {Field} from "../Poseidon/Field.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";

/**
 * @title PublicMemoLib
 * @notice DarkPool's public-memo escrow, kept out of the pool's runtime code for EIP-170 room.
 * @dev A linked public library like DarkPoolAdmin: DarkPool delegatecalls it from its guarded `publicTransfer`, so
 *      msg.sender is the poster, address(this) is the pool, and the escrow, memo record and event belong to the
 *      pool. It holds no state and no owner; a change ships only as a new DarkPool implementation.
 */
library PublicMemoLib {
    using SafeERC20 for IERC20;

    function publicTransfer(
        DarkPool.MemoStorage storage m,
        uint256 _ownerX,
        uint256 _ownerY,
        address _asset,
        uint256 _value,
        uint256 _timelock,
        uint256 _salt
    ) external {
        if (_value == 0) revert DarkPool.ValueZero();
        if (_value > type(uint128).max) revert DarkPool.ValueTooLarge();
        // public_claim compares the timelock `as u64`; an unbounded value truncates in-circuit and voids the lock.
        if (_timelock > type(uint64).max) revert DarkPool.TimelockTooLarge();
        // The memo stores no depositor, so an off-curve/identity owner burns the escrow unrecoverably.
        if (!BabyJubJub.isValidPoint(_ownerX, _ownerY))
            revert DarkPool.InvalidMemoOwnerPoint();

        Field.Type[] memory inputs = new Field.Type[](6);
        inputs[0] = Field.toField(_value);
        inputs[1] = Field.toField(uint256(uint160(_asset)));
        inputs[2] = Field.toField(_timelock);
        inputs[3] = Field.toField(_ownerX);
        inputs[4] = Field.toField(_ownerY);
        inputs[5] = Field.toField(_salt);

        bytes32 memoId = Field.toBytes32(Poseidon2.hash(inputs));

        if (m.isValidPublicMemo[memoId]) revert DarkPool.MemoCollision();

        uint256 bal0 = IERC20(_asset).balanceOf(address(this));
        IERC20(_asset).safeTransferFrom(msg.sender, address(this), _value);
        if (IERC20(_asset).balanceOf(address(this)) - bal0 != _value)
            revert DarkPool.FeeOnTransferUnsupported();
        m.isValidPublicMemo[memoId] = true;

        emit DarkPool.NewPublicMemo(memoId, _asset, _value, _timelock, _salt);
    }
}
