// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

import {BundleExecutor} from "../adaptors/BundleExecutor.sol";
import {IDarkPool} from "../interfaces/IDarkPool.sol";

// Test-only: proves the nonReentrant guard blocks reentrancy through the arbitrary-call surface.
contract ReentrantBundleAttacker {
    BundleExecutor public immutable executor;

    constructor(address _executor) {
        executor = BundleExecutor(_executor);
    }

    // Throwaway args are fine: nonReentrant reverts at function entry, before any arg validation.
    function attack() external {
        bytes memory proof = "";
        bytes32[] memory publicInputs = new bytes32[](18);
        BundleExecutor.BundleCall[]
            memory calls = new BundleExecutor.BundleCall[](0);
        address[] memory trackedAssets = new address[](0);
        address[] memory recipients = new address[](0);
        IDarkPool.BoundContext memory ctx;
        executor.execute(
            proof,
            publicInputs,
            ctx,
            calls,
            type(uint256).max,
            trackedAssets,
            recipients
        );
    }
}
