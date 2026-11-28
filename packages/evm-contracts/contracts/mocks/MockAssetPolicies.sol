// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

import {IAssetPolicy} from "../interfaces/IAssetPolicy.sol";

/// @notice Refuses every entry; installed to prove that no spend or exit path consults the policy.
contract RevertingAssetPolicy is IAssetPolicy {
    error PolicyRefusesEverything(address asset, uint256 amount);

    function checkEntry(address asset, uint256 amount) external pure {
        revert PolicyRefusesEverything(asset, amount);
    }
}

/// @notice Consumes all gas forwarded to it, so any path that calls it runs out of gas.
contract GasBurningAssetPolicy is IAssetPolicy {
    function checkEntry(address, uint256) external pure {
        assembly {
            invalid()
        }
    }
}
