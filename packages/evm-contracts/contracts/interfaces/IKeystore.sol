// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

/**
 * @title IKeystore
 * @notice What every spend, of either owner kind, asks of the keystore: is the keystore root its proof used recent,
 *         and is the proof's public time inside the window.
 */
interface IKeystore {
    /// @notice True for the current root (never expires) and for a root superseded less than `rootWindow` ago.
    ///         Recency alone does not bound the proof time, so a spend check calls requireSpendable.
    function isRecentRoot(bytes32 root) external view returns (bool);

    /// @notice Reverts unless `root` is recent, `proofNow` lies in [block.timestamp - rootWindow,
    ///         block.timestamp + NOW_TOLERANCE], and, for a superseded root, `proofNow` is at most NOW_TOLERANCE
    ///         after its supersession: a spend proof made while its root was current may wait as long as that root
    ///         stays recent. A rotation or recovery therefore hands over with an overlap: the scheduled key spends
    ///         from eta - NOW_TOLERANCE in block time and the key it replaces until eta + rootWindow, and a schedule
    ///         cancelled before eta - NOW_TOLERANCE never spends.
    function requireSpendable(bytes32 root, uint256 proofNow) external view;
}
