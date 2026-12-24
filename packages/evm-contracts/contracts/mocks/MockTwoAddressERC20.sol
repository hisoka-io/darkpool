// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

import {MockERC20} from "./MockERC20.sol";

/// @notice One token that answers at two addresses: this contract and its second entry point read and move the same
///         balances, as a token with a legacy and a proxy address does.
contract MockTwoAddressERC20 is MockERC20 {
    address public immutable secondEntry;

    error NotSecondEntry(address caller);

    constructor() MockERC20("Two Address", "TWO", 18) {
        secondEntry = address(new MockSecondEntryPoint(this));
    }

    function moveFor(address from, address to, uint256 value) external {
        if (msg.sender != secondEntry) revert NotSecondEntry(msg.sender);
        _transfer(from, to, value);
    }
}

contract MockSecondEntryPoint {
    MockTwoAddressERC20 public immutable token;

    constructor(MockTwoAddressERC20 token_) {
        token = token_;
    }

    function balanceOf(address account) external view returns (uint256) {
        return token.balanceOf(account);
    }

    function transfer(address to, uint256 value) external returns (bool) {
        token.moveFor(msg.sender, to, value);
        return true;
    }
}
