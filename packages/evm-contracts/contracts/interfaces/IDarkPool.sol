// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

interface IDarkPool {
    /// @notice Deposits public assets into the shielded pool; pulls the value from the caller.
    function deposit(
        bytes calldata _proof,
        bytes32[] calldata _publicInputs
    ) external;

    /// @notice Used by adaptors to "pull" funds out of the shielded pool synchronously.
    function withdraw(
        bytes calldata _proof,
        bytes32[] calldata _publicInputs
    ) external;

    /// @notice Deposits funds back into the shielded pool as a public memo.
    function publicTransfer(
        uint256 _ownerX,
        uint256 _ownerY,
        address _asset,
        uint256 _value,
        uint256 _timelock,
        uint256 _salt
    ) external;
}
