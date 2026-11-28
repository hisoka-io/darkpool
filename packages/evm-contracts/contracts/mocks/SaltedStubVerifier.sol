// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

/// @dev Test-only verifier that unconditionally accepts. The immutable salt is part of the runtime code, so each
///      salt gives a distinct code hash, as two versions' real verifiers have.
contract SaltedStubVerifier {
    uint256 public immutable salt;

    constructor(uint256 salt_) {
        salt = salt_;
    }

    function verify(
        bytes calldata,
        bytes32[] calldata
    ) external pure returns (bool) {
        return true;
    }
}
