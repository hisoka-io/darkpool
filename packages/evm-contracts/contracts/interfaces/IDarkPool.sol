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

    /// @notice What a public payer escrows into a payee's posted core: the words the payee's posting proof binds
    ///         (NoteLib.postingActionParams). The escrow is keyed by the leaf H_LEAF([core, asset_id, value])
    ///         and these terms.
    /// @param refundTo who takes the escrow back once the refund opens; never zero
    /// @param expiry the time the payee's posting is due by; the refund opens REFUND_DELAY after it
    struct PostingTerms {
        uint256 core;
        uint256 assetId;
        uint256 minValue;
        address refundTo;
        uint64 expiry;
    }

    /// @notice Deposits public assets into the shielded pool; pulls the value from the caller.
    function deposit(
        bytes calldata _proof,
        bytes32[] calldata _publicInputs,
        BoundContext calldata _ctx
    ) external;

    /// @notice Withdraws to the statement's recipient. A recipient with code must affirm `_intentHash`; a recipient
    ///         without code takes only a zero intent. NoteLib.INTENT_NO_CALL pays either without asking, unless the
    ///         recipient is a contract that makes this call itself.
    function withdraw(
        bytes calldata _proof,
        bytes32[] calldata _publicInputs,
        BoundContext calldata _ctx,
        bytes32 _intentHash
    ) external;

    /// @notice Escrows `value` of the terms' asset from the caller for the leaf H_LEAF([core, asset_id, value]).
    function payPosting(PostingTerms calldata _terms, uint256 _value) external;

    /// @notice Completes an escrow with the payee's posting proof of its core: inserts the leaf as a note.
    function completePosting(
        PostingTerms calldata _terms,
        uint256 _value,
        Posting calldata _posting
    ) external;

    /// @notice Pays an escrow back to its refund address once the refund opens, under any pause.
    function refundPosting(
        PostingTerms calldata _terms,
        uint256 _value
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
