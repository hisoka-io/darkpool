// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

interface IDarkPool {
    /// @notice The words of a proof's bound_params_hash that travel beside the proof. The pool rebuilds the hash from
    ///         these, its own chain id and address, the entrypoint's circuit id and the action's parameters, and
    ///         refuses a proof whose bound_params_hash differs.
    /// @param submitter the only allowed msg.sender, or zero for anyone
    /// @param expiry the last valid block timestamp, or zero for none
    /// @param record the action's 64-byte sender record, emitted as SenderRecord and bound through data_hash
    struct BoundContext {
        address submitter;
        uint64 expiry;
        uint256[2] record;
    }

    /// @notice Deposits public assets into the shielded pool; pulls the value from the caller.
    function deposit(
        bytes calldata _proof,
        bytes32[] calldata _publicInputs,
        BoundContext calldata _ctx
    ) external;

    /// @notice Withdraws to the statement's recipient. A recipient with code must affirm `_intentHash`; a recipient
    ///         without code takes only a zero intent.
    function withdraw(
        bytes calldata _proof,
        bytes32[] calldata _publicInputs,
        BoundContext calldata _ctx,
        bytes32 _intentHash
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
