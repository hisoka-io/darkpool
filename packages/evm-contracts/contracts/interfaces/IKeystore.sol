// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

/**
 * @title IKeystore
 * @notice What a spend of an account-owned note asks of the keystore: is the keystore root its proof used recent,
 *         and is the proof's public time inside the window.
 */
interface IKeystore {
    /// @notice True for the current root (never expires) and for a root superseded less than `rootWindow` ago.
    function isRecentRoot(bytes32 root) external view returns (bool);

    /// @notice Reverts unless `root` is recent and `proofNow` lies in [block.timestamp - rootWindow,
    ///         block.timestamp + NOW_TOLERANCE]: a spend proof may wait as long as its root stays recent. A
    ///         rotation therefore hands over with an overlap: the scheduled key spends from eta - NOW_TOLERANCE in
    ///         block time and the key it replaces until eta + rootWindow.
    function requireSpendable(bytes32 root, uint256 proofNow) external view;
}
