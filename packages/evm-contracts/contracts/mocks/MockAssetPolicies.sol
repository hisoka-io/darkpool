// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

import {IAssetPolicy} from "../interfaces/IAssetPolicy.sol";

/// @notice Refuses every entry; installed to prove that no spend or exit path consults the policy.
contract RevertingAssetPolicy is IAssetPolicy {
    error PolicyRefusesEverything(address asset, uint256 amount);

    function checkEntry(address asset, uint256 amount) external pure {
        revert PolicyRefusesEverything(asset, amount);
    }

    function checkCompletion(
        address asset,
        uint256 amount,
        uint256
    ) external pure {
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

    function checkCompletion(address, uint256, uint256) external pure {
        assembly {
            invalid()
        }
    }
}

/// @notice Forwards an entry check, so the policy sees a contract caller that differs from tx.origin.
contract AssetPolicyCaller {
    function checkEntry(
        IAssetPolicy policy,
        address asset,
        uint256 amount
    ) external view {
        policy.checkEntry(asset, amount);
    }

    function checkCompletion(
        IAssetPolicy policy,
        address asset,
        uint256 amount,
        uint256 cores
    ) external view {
        policy.checkCompletion(asset, amount, cores);
    }
}
