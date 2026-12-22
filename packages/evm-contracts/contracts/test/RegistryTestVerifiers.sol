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

/// @notice Test-only verifier that accepts everything once its pairing precompile answers and, like the generated
///         verifiers, gives that call exactly its price and answers false when it fails: an under-funded call to it
///         reads as a rejection.
contract PrecompileGatedVerifier {
    address private constant PAIRING = address(0x0f);
    uint256 private constant PAIRS = 4;
    uint256 private constant PAIRING_GAS = 37_700 + 32_600 * PAIRS;

    function verify(
        bytes calldata,
        bytes32[] calldata
    ) external view returns (bool) {
        (bool ok, bytes memory answer) = PAIRING.staticcall{gas: PAIRING_GAS}(
            new bytes(384 * PAIRS)
        );
        return ok && answer.length == 32 && abi.decode(answer, (uint256)) == 1;
    }
}

/// @notice Test-only verifier that checks the first `count` words of a statement and nothing else.
contract FirstWordsVerifier {
    uint256 private immutable count;
    bytes32 private immutable prefixHash;

    constructor(uint256 count_, bytes32[] memory statement) {
        count = count_;
        prefixHash = _prefixHash(statement, count_);
    }

    function verify(
        bytes calldata,
        bytes32[] calldata statement
    ) external view returns (bool) {
        return _prefixHash(statement, count) == prefixHash;
    }

    function _prefixHash(
        bytes32[] memory statement,
        uint256 words
    ) private pure returns (bytes32 hash) {
        for (uint256 i; i < words; ++i) {
            hash = keccak256(abi.encode(hash, statement[i]));
        }
    }
}
