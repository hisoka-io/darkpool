// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

import {IWithdrawRecipient} from "../interfaces/IWithdrawRecipient.sol";

/// @dev Test-only sender that runs several calls in one transaction, in order, and bubbles the first revert.
contract ActionBatcher {
    function run(address[] calldata targets, bytes[] calldata calls) external {
        for (uint256 i; i < targets.length; ++i) {
            (bool ok, bytes memory reason) = targets[i].call(calls[i]);
            if (!ok) {
                assembly ("memory-safe") {
                    revert(add(reason, 0x20), mload(reason))
                }
            }
        }
    }
}

/// @dev Test-only withdraw recipient that affirms every pull and records the last one.
contract AcceptingRecipient is IWithdrawRecipient {
    bytes32 public lastNullifier;
    uint256 public lastIntent;

    function acceptWithdraw(
        bytes32 nullifier,
        uint256 intentHash
    ) external returns (bytes4) {
        lastNullifier = nullifier;
        lastIntent = intentHash;
        return IWithdrawRecipient.acceptWithdraw.selector;
    }
}

/// @dev Test-only keystore whose spend check the test switches between accepting every root and reverting. It vouches for
///      every root either way, as a keystore that refuses spends still holds its current root, so a standby seeded from
///      it stays current.
contract SwitchableKeystore {
    error KeystoreDown();

    bool public down;

    function setDown(bool down_) external {
        down = down_;
    }

    function isRecentRoot(bytes32) external pure returns (bool) {
        return true;
    }

    function requireSpendable(bytes32, uint256) external view {
        if (down) revert KeystoreDown();
    }
}
