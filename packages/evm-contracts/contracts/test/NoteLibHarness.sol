// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

import {NoteLib} from "../libraries/NoteLib.sol";

/// Exposes NoteLib for the cross-language parity and gas tests.
contract NoteLibHarness {
    function isOnGrumpkin(uint256 x, uint256 y) external pure returns (bool) {
        return NoteLib.isOnGrumpkin(x, y);
    }

    function assetId(
        address token,
        uint256 chainId
    ) external pure returns (uint256) {
        return NoteLib.assetId(token, chainId);
    }

    function localToken(uint256 id) external view returns (address) {
        return NoteLib.localToken(id);
    }

    function taggedHash(
        uint256 tag,
        uint256[] calldata input
    ) external pure returns (uint256) {
        return NoteLib.taggedHash(tag, input);
    }

    function noteCore(
        uint256[7] calldata preimage
    ) external pure returns (uint256) {
        return NoteLib.noteCore(preimage);
    }

    function noteLeaf(
        uint256 core,
        uint256 id,
        uint256 value
    ) external pure returns (uint256) {
        return NoteLib.noteLeaf(core, id, value);
    }

    function completeCiphertextHead(
        uint256 ct0,
        uint256 ct1,
        uint256 id,
        uint256 value
    ) external pure returns (uint256, uint256) {
        return NoteLib.completeCiphertextHead(ct0, ct1, id, value);
    }

    function ruleHash(
        uint256 kind,
        uint256[8] memory words
    ) external pure returns (uint256) {
        return NoteLib.ruleHash(kind, words);
    }

    function dataHash(
        uint256 r0,
        uint256 r1,
        uint256[] memory ruleBlob
    ) external pure returns (bytes32) {
        return NoteLib.dataHash(r0, r1, ruleBlob);
    }

    function owner(
        uint256 akX,
        uint256 akY,
        uint256 nkX,
        uint256 nkY,
        uint256 recovery
    ) external pure returns (uint256) {
        return NoteLib.owner(akX, akY, nkX, nkY, recovery);
    }

    function recoveryWord(
        uint256 rk,
        uint256 payout
    ) external pure returns (uint256) {
        return NoteLib.recoveryWord(rk, payout);
    }

    function authorityWord(
        uint256 akX,
        uint256 akY,
        uint256 recovery
    ) external pure returns (uint256) {
        return NoteLib.authorityWord(akX, akY, recovery);
    }

    function handle(
        uint256 accountId,
        uint256 blind
    ) external pure returns (uint256) {
        return NoteLib.handle(accountId, blind);
    }

    function accountOwner(
        uint256 handle_,
        uint256 nkX,
        uint256 nkY,
        uint256 ownerTag
    ) external pure returns (uint256) {
        return NoteLib.accountOwner(handle_, nkX, nkY, ownerTag);
    }

    function boundParamsHash(
        uint256 circuitId,
        address submitter,
        uint64 expiry,
        bytes32 actionParams,
        bytes32 recordHash
    ) external view returns (uint256) {
        return
            NoteLib.boundParamsHash(
                circuitId,
                submitter,
                expiry,
                actionParams,
                recordHash
            );
    }

    function boundParamsHashFor(
        uint256 chainId,
        address pool,
        uint256 circuitId,
        address submitter,
        uint64 expiry,
        bytes32 actionParams,
        bytes32 recordHash
    ) external pure returns (uint256) {
        return
            NoteLib.boundParamsHashFor(
                chainId,
                pool,
                circuitId,
                submitter,
                expiry,
                actionParams,
                recordHash
            );
    }

    function plainActionParams(
        uint256 circuitId
    ) external pure returns (bytes32) {
        return NoteLib.plainActionParams(circuitId);
    }

    function withdrawActionParams(
        address recipient,
        bytes32 intentHash
    ) external pure returns (bytes32) {
        return NoteLib.withdrawActionParams(recipient, intentHash);
    }

    function feeActionParams(
        address adapter,
        bytes32 intentHash
    ) external pure returns (bytes32) {
        return NoteLib.feeActionParams(adapter, intentHash);
    }

    function completionActionParams(
        address target,
        bytes32 callHash,
        NoteLib.CoreBound[] memory cores,
        address refund,
        uint64 expiry
    ) external pure returns (bytes32) {
        return
            NoteLib.completionActionParams(
                target,
                callHash,
                cores,
                refund,
                expiry
            );
    }

    function postingActionParams(
        uint256 core,
        uint256 id,
        uint256 minValue,
        address refundTo,
        uint64 expiry
    ) external pure returns (bytes32) {
        return
            NoteLib.postingActionParams(core, id, minValue, refundTo, expiry);
    }

    function swapActionParams(
        uint256 termsCommitment
    ) external pure returns (bytes32) {
        return NoteLib.swapActionParams(termsCommitment);
    }

    function feeIntentHash(
        uint256 pairedBoundHash,
        uint256 pairedKey,
        bytes32 noxPaymentId
    ) external pure returns (bytes32) {
        return NoteLib.feeIntentHash(pairedBoundHash, pairedKey, noxPaymentId);
    }

    function timeWord(
        uint64 proofNow,
        uint64 rootTime
    ) external pure returns (uint256) {
        return NoteLib.timeWord(proofNow, rootTime);
    }

    function splitTimeWord(
        uint256 word
    ) external pure returns (uint64, uint64) {
        return NoteLib.splitTimeWord(word);
    }

    function requireBoundContext(
        address submitter,
        uint64 expiry
    ) external view {
        NoteLib.requireBoundContext(submitter, expiry);
    }
}
