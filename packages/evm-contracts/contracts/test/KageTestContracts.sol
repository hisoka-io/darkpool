// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

import {KageRegistry} from "../kage/KageRegistry.sol";

/// @notice Test-only storage-preserving upgrade target: adds only a pure view.
/// @custom:oz-upgrades-unsafe-allow missing-initializer
contract KageRegistryV2Mock is KageRegistry {
    function version() external pure returns (uint256) {
        return 2;
    }
}
