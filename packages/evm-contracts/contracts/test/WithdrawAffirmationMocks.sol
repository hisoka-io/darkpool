// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

import {IWithdrawRecipient} from "../interfaces/IWithdrawRecipient.sol";
import {IDarkPool} from "../interfaces/IDarkPool.sol";
import {Delegation} from "../libraries/Delegation.sol";

// Test-only: implements the interface but answers with a value that is not the magic selector.
contract WrongMagicRecipient is IWithdrawRecipient {
    function acceptWithdraw(bytes32, uint256) external pure returns (bytes4) {
        return bytes4(keccak256("notTheMagicValue()"));
    }
}

// Test-only: implements the interface and refuses every pull by reverting.
contract RejectingRecipient is IWithdrawRecipient {
    error NotMyWithdraw();

    function acceptWithdraw(bytes32, uint256) external pure returns (bytes4) {
        revert NotMyWithdraw();
    }
}

/**
 * @notice Test-only DarkPool stand-in that drives the affirmation callback with caller-chosen arguments.
 * @dev A recipient's intent binding is only reachable while a pull is in flight, and the real pool's
 *      nonReentrant makes a second pull unreachable through it. Standing in for the pool is what puts a
 *      mismatched second affirmation inside the window the recipient holds open.
 */
contract PullProbeDarkPool {
    bytes32 public probeNullifier;
    uint256 public probeIntent;

    function setProbe(bytes32 nullifier, uint256 intentHash) external {
        probeNullifier = nullifier;
        probeIntent = intentHash;
    }

    function withdraw(
        bytes calldata,
        bytes32[] calldata,
        IDarkPool.BoundContext calldata,
        bytes32
    ) external {
        IWithdrawRecipient(msg.sender).acceptWithdraw(
            probeNullifier,
            probeIntent
        );
    }
}

// Test-only: affirms every pull, so a delegated account running it accepts an intent-bound withdraw.
contract AffirmingRecipient is IWithdrawRecipient {
    function acceptWithdraw(bytes32, uint256) external pure returns (bytes4) {
        return IWithdrawRecipient.acceptWithdraw.selector;
    }
}

// Test-only: exposes the delegation checks, the pure ones to byte strings no client can store (an EIP-7851
// indicator among them) and the account ones to what a client can.
contract DelegationProbe {
    function isEoaDelegation(bytes memory code) external pure returns (bool) {
        return Delegation.isEoaDelegation(code);
    }

    function holdsEcdsaKey(bytes memory code) external pure returns (bool) {
        return Delegation.holdsEcdsaKey(code);
    }

    function isDelegatedEoaAt(address account) external view returns (bool) {
        return Delegation.isDelegatedEoa(account);
    }

    function holdsEcdsaKeyAt(address account) external view returns (bool) {
        return Delegation.holdsEcdsaKey(account);
    }

    function isEip7702Delegation(
        bytes memory code
    ) external pure returns (bool) {
        return Delegation.isEip7702Delegation(code);
    }
}
