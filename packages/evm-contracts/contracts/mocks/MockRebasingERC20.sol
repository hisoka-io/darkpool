// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

import {MockERC20} from "./MockERC20.sol";

/// @notice A holder's balance moves with no transfer, as a rebase does from that holder's view.
contract MockRebasingERC20 is MockERC20 {
    constructor(
        string memory name,
        string memory symbol,
        uint8 decimals_
    ) MockERC20(name, symbol, decimals_) {}

    function rebaseHolder(address holder, uint256 newBalance) external {
        uint256 current = balanceOf(holder);
        if (newBalance > current) _mint(holder, newBalance - current);
        else _burn(holder, current - newBalance);
    }
}
