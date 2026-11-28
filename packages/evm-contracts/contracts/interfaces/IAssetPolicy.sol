// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

/// @notice Entry-only asset policy the pool consults before it pulls tokens in. Never consulted on a spend or exit.
interface IAssetPolicy {
    /// @notice Reverts unless `amount` of `asset` may enter the calling pool. Called with STATICCALL.
    function checkEntry(address asset, uint256 amount) external view;
}
