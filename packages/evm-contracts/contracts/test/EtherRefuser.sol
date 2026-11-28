// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

/// @notice A payee that refuses ether, to exercise the router's failed-payout path.
contract EtherRefuser {
    error NoEther();

    receive() external payable {
        revert NoEther();
    }
}
