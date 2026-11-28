// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

/// @notice Test-only verifier that accepts exactly one (proof, statement) pair.
contract PinnedProofVerifier {
    bytes32 private immutable proofHash;
    bytes32 private immutable statementHash;

    constructor(bytes32 proofHash_, bytes32 statementHash_) {
        proofHash = proofHash_;
        statementHash = statementHash_;
    }

    function verify(
        bytes calldata proof,
        bytes32[] calldata statement
    ) external view returns (bool) {
        return
            keccak256(proof) == proofHash &&
            keccak256(abi.encodePacked(statement)) == statementHash;
    }
}

/// @notice Test-only verifier that checks the statement and ignores the proof bytes.
contract StatementOnlyVerifier {
    bytes32 private immutable statementHash;

    constructor(bytes32 statementHash_) {
        statementHash = statementHash_;
    }

    function verify(
        bytes calldata,
        bytes32[] calldata statement
    ) external view returns (bool) {
        return keccak256(abi.encodePacked(statement)) == statementHash;
    }
}

/// @notice Test-only verifier that accepts its pinned pair cheaply and accepts anything else only after burning all
///         the gas it is given, so an under-funded call to it reverts instead of returning.
contract GasBurningVerifier {
    bytes32 private immutable proofHash;
    bytes32 private immutable statementHash;

    constructor(bytes32 proofHash_, bytes32 statementHash_) {
        proofHash = proofHash_;
        statementHash = statementHash_;
    }

    function verify(
        bytes calldata proof,
        bytes32[] calldata statement
    ) external view returns (bool) {
        if (
            keccak256(proof) == proofHash &&
            keccak256(abi.encodePacked(statement)) == statementHash
        ) return true;
        uint256 sink;
        for (uint256 i; i < type(uint256).max; ++i) {
            sink = uint256(keccak256(abi.encode(sink, i)));
        }
        return sink != 1;
    }
}
