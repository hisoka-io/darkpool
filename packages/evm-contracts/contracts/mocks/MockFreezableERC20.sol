// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

import {MockERC20} from "./MockERC20.sol";

/// @notice An issuer-blacklist token: a frozen account can neither send nor receive.
contract MockFreezableERC20 is MockERC20 {
    mapping(address => bool) public frozen;

    error AccountFrozen(address account);

    constructor(
        string memory name,
        string memory symbol,
        uint8 decimals_
    ) MockERC20(name, symbol, decimals_) {}

    function setFrozen(address account, bool isFrozen) external {
        frozen[account] = isFrozen;
    }

    function _update(
        address from,
        address to,
        uint256 value
    ) internal virtual override {
        if (frozen[from]) revert AccountFrozen(from);
        if (frozen[to]) revert AccountFrozen(to);
        super._update(from, to, value);
    }
}
