// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

import {NoteV2Lib} from "../libraries/NoteV2Lib.sol";

/// Exposes NoteV2Lib for the cross-language parity and gas tests.
contract NoteV2Harness {
    function isOnGrumpkin(uint256 x, uint256 y) external pure returns (bool) {
        return NoteV2Lib.isOnGrumpkin(x, y);
    }

    function assetId(
        address token,
        uint256 chainId
    ) external pure returns (uint256) {
        return NoteV2Lib.assetId(token, chainId);
    }

    function localToken(uint256 id) external view returns (address) {
        return NoteV2Lib.localToken(id);
    }

    function taggedHash(
        uint256 tag,
        uint256[] calldata input
    ) external pure returns (uint256) {
        return NoteV2Lib.taggedHash(tag, input);
    }

    function owner(
        uint256 akX,
        uint256 akY,
        uint256 nkX,
        uint256 nkY
    ) external pure returns (uint256) {
        return NoteV2Lib.owner(akX, akY, nkX, nkY);
    }

    function claimMemoId(
        address token,
        uint256 value,
        uint256 timelock,
        uint256 ownerHash,
        uint256 salt
    ) external view returns (uint256) {
        return NoteV2Lib.claimMemoId(token, value, timelock, ownerHash, salt);
    }

    function claimMemoIdFor(
        address token,
        uint256 chainId,
        uint256 value,
        uint256 timelock,
        uint256 ownerHash,
        uint256 salt
    ) external pure returns (uint256) {
        return
            NoteV2Lib.claimMemoIdFor(
                token,
                chainId,
                value,
                timelock,
                ownerHash,
                salt
            );
    }

    function boundParamsHash(
        uint256 circuitId,
        address submitter,
        uint64 expiry,
        bytes32 ruleTableRoot,
        bytes32 actionParams
    ) external view returns (uint256) {
        return
            NoteV2Lib.boundParamsHash(
                circuitId,
                submitter,
                expiry,
                ruleTableRoot,
                actionParams
            );
    }

    function boundParamsHashFor(
        uint256 chainId,
        address pool,
        uint256 circuitId,
        address submitter,
        uint64 expiry,
        bytes32 ruleTableRoot,
        bytes32 actionParams
    ) external pure returns (uint256) {
        return
            NoteV2Lib.boundParamsHashFor(
                chainId,
                pool,
                circuitId,
                submitter,
                expiry,
                ruleTableRoot,
                actionParams
            );
    }

    function withdrawActionParams(
        address recipient,
        bytes32 intentHash
    ) external pure returns (bytes32) {
        return NoteV2Lib.withdrawActionParams(recipient, intentHash);
    }

    function requireBoundContext(
        address submitter,
        uint64 expiry
    ) external view {
        NoteV2Lib.requireBoundContext(submitter, expiry);
    }
}
