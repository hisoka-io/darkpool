// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

import {MockERC20} from "./MockERC20.sol";

/// @notice A token that refuses an approval of 0, so an allowance is raised only directly.
contract MockZeroApprovalRefusingERC20 is MockERC20 {
    error ZeroApproval();

    constructor(
        string memory name,
        string memory symbol,
        uint8 decimals_
    ) MockERC20(name, symbol, decimals_) {}

    function approve(
        address spender,
        uint256 value
    ) public override returns (bool) {
        if (value == 0) revert ZeroApproval();
        return super.approve(spender, value);
    }
}
