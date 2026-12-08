// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

import {NoteLib} from "../libraries/NoteLib.sol";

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

    /// @notice What an adaptor spend binds through its action parameters (NoteLib.completionActionParams): the call
    ///         data its target receives and, per partial note the spend completes, its core, asset and least value.
    /// @param refund must be zero: a completion that cannot complete reverts the whole spend, so it escrows nothing
    /// @param expiry the last valid block timestamp, or zero for none
    struct Completion {
        bytes data;
        NoteLib.CoreBound[] cores;
        address refund;
        uint64 expiry;
    }

    /// @notice A posting proof: a partial note's core with its compliance ciphertext, asset and value at zero.
    struct Posting {
        bytes proof;
        bytes32[] publicInputs;
        BoundContext ctx;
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

    /// @notice Withdraws to an adaptor and completes partial notes from what it sends back, in one transaction.
    function withdrawToAdaptor(
        bytes calldata _proof,
        bytes32[] calldata _publicInputs,
        BoundContext calldata _ctx,
        Completion calldata _completion,
        Posting[] calldata _postings
    ) external;
}
