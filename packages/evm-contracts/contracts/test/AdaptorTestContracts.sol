// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {IAdaptor} from "../interfaces/IAdaptor.sol";

/**
 * @notice Test-only adaptor. `data` is abi.encode(address[] tokens, uint256[] amounts, bytes reentry, bytes4 answer):
 *         it sends amounts[i] of tokens[i] from its own balance to the pool, then, when `reentry` is not empty, calls
 *         the pool with it and bubbles a failure, and returns `answer`.
 */
contract ScriptedAdaptor is IAdaptor {
    address public lastAsset;
    uint256 public lastValue;

    function onAdaptorSpend(
        address asset,
        uint256 value,
        bytes calldata data
    ) external returns (bytes4) {
        (lastAsset, lastValue) = (asset, value);
        (
            address[] memory tokens,
            uint256[] memory amounts,
            bytes memory reentry,
            bytes4 answer
        ) = abi.decode(data, (address[], uint256[], bytes, bytes4));
        for (uint256 i; i < tokens.length; ++i) {
            IERC20(tokens[i]).transfer(msg.sender, amounts[i]);
        }
        if (reentry.length != 0) {
            (bool ok, bytes memory ret) = msg.sender.call(reentry);
            if (!ok) {
                assembly ("memory-safe") {
                    revert(add(ret, 0x20), mload(ret))
                }
            }
        }
        return answer;
    }
}
