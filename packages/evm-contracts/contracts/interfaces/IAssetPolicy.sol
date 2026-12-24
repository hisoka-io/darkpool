// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

/// @notice Entry-only asset policy the pool consults when tokens come in. Never consulted on a spend or exit.
interface IAssetPolicy {
    /// @notice Reverts unless `amount` of `asset` may enter the calling pool, which has not received it yet. Called
    ///         with STATICCALL.
    function checkEntry(address asset, uint256 amount) external view;

    /// @notice Reverts unless `amount` of `asset`, which the calling pool has already received (an adaptor spend's
    ///         return), may stay as an entry. `cores` is the number of cores the spend names. The pool reads each
    ///         core's gain at that core's own token address, so with `cores` above one the policy must admit only
    ///         assets it lists, one address per token: a token that answers at a second address would have one
    ///         return read as two gains. Called with STATICCALL.
    function checkCompletion(
        address asset,
        uint256 amount,
        uint256 cores
    ) external view;
}
