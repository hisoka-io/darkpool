// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

import {IKeystore} from "../interfaces/IKeystore.sol";
import {IProofVerifier} from "../interfaces/IProofVerifier.sol";

/// @dev Test-only verifier whose answer the test sets.
contract ToggleVerifier {
    bool public accept = true;

    function setAccept(bool accept_) external {
        accept = accept_;
    }

    function verify(
        bytes calldata,
        bytes32[] calldata
    ) external view returns (bool) {
        return accept;
    }
}

/// @dev Test-only caller that prices the spend-side keystore check as DarkPool would pay it: one external call
///      into a cold keystore.
contract KeystoreSpendProbe {
    function measure(
        IKeystore keystore,
        bytes32 root,
        uint256 proofNow
    ) external view returns (uint256 gasUsed) {
        uint256 start = gasleft();
        keystore.requireSpendable(root, proofNow);
        gasUsed = start - gasleft();
    }
}

/// @dev Test-only caller that prices one verification as a pool pays it: one external call into a cold verifier.
contract VerifierGasProbe {
    error Rejected();

    function measure(
        IProofVerifier verifier,
        bytes calldata proof,
        bytes32[] calldata publicInputs
    ) external view returns (uint256 gasUsed) {
        uint256 start = gasleft();
        bool ok = verifier.verify(proof, publicInputs);
        gasUsed = start - gasleft();
        if (!ok) revert Rejected();
    }
}
