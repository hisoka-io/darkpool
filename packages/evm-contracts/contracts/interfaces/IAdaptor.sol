// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

/// @notice A contract an adaptor spend pays into. The pool calls it once per spend, after paying it, under the pool's
///         reentrancy lock; whatever it sends back to the pool before returning completes the spend's partial notes.
interface IAdaptor {
    /// @param asset the token the pool paid this contract
    /// @param value the amount paid, which the spend proof fixed
    /// @param data the call data the spend proof bound through its call hash
    /// @return the selector of this function, so a contract that merely accepts any call is refused
    function onAdaptorSpend(
        address asset,
        uint256 value,
        bytes calldata data
    ) external returns (bytes4);
}
