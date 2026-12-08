// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

import {MockERC20} from "./MockERC20.sol";

/// @dev Test-only token that, once armed, reports `extra` more in `holder`'s balance from the next transfer into it on:
///      what a hostile or buggy token can answer to a pool that measures what it received.
contract MockInflatingERC20 is MockERC20 {
    address public holder;
    uint256 public extra;
    uint256 private armed;

    constructor() MockERC20("Inflating", "INF", 18) {}

    function arm(address holder_, uint256 extra_) external {
        holder = holder_;
        armed = extra_;
    }

    function balanceOf(address account) public view override returns (uint256) {
        uint256 b = super.balanceOf(account);
        return account == holder ? b + extra : b;
    }

    function _update(
        address from,
        address to,
        uint256 value
    ) internal override {
        super._update(from, to, value);
        if (armed != 0 && to == holder) {
            extra = armed;
            armed = 0;
        }
    }
}
