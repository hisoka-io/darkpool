// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

import {IProofVerifier} from "../interfaces/IProofVerifier.sol";

/**
 * @title RevertingVerifier
 * @notice Holds a DarkPool verifier slot shut: before its real verifier is live, after the VerifierRegistry removes
 *         the live verifier, and while it suspends an exit circuit. Every call reverts, so the circuit behind the
 *         slot accepts nothing until the registry activates or restores a verifier.
 * @dev Lives outside `contracts/verifiers/`, which holds only generated verifiers pinned by the VK identity check.
 */
contract RevertingVerifier is IProofVerifier {
    error VerifierNotConfigured();

    function verify(
        bytes calldata,
        bytes32[] calldata
    ) external pure returns (bool) {
        revert VerifierNotConfigured();
    }
}
