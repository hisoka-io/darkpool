// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

/// @notice Test-only second verifier: the proof of a one-word statement w is keccak256(abi.encode(w, key)), so a test
///         proves exactly the words it chooses, under an assumption the pool's proof system does not share. It passes the
///         registry's preflight: a changed word or one flipped proof bit is refused.
contract SecondProofTestVerifier {
    bytes32 public immutable key;

    constructor(bytes32 key_) {
        key = key_;
    }

    function proofFor(bytes32 word) external view returns (bytes memory) {
        return abi.encode(keccak256(abi.encode(word, key)));
    }

    function verify(
        bytes calldata proof,
        bytes32[] calldata statement
    ) external view returns (bool) {
        return
            statement.length == 1 &&
            proof.length == 32 &&
            bytes32(proof) == keccak256(abi.encode(statement[0], key));
    }
}
