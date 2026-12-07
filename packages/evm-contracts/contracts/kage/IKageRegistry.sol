// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

/// @notice A staked Kage solver's current key, for parties that choose to deal only with staked solvers.
///         `KageSettlement` never reads it: a settlement is open to any submitter.
interface IKageRegistry {
    /// @notice The key `solverId` signs with right now, or `address(0)` when the solver is unknown, exiting, exited,
    ///         frozen or staked below the current minimum.
    function settlementSigner(uint256 solverId) external view returns (address);
}
