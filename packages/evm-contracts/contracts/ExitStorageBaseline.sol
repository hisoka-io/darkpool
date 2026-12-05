// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

/**
 * @title ExitStorageBaseline (frozen)
 * @notice The launch layout of ExitControls' namespace, pinned for the upgrade-safety gate: validateUpgrade(
 *         ExitStorageBaseline, DarkPool) fails on any storage-incompatible change to it. DarkPoolStorageBaseline cannot
 *         catch one, because it inherits the live ExitControls and moves with it. Only STORAGE is load-bearing: the
 *         namespace, its ordered members and the member types. Advanced by a reviewed human edit only.
 */
contract ExitStorageBaseline {
    struct HatchFlow {
        uint256 base;
        uint256 used;
        uint64 epoch;
        uint64 window;
    }

    /// @custom:storage-location erc7201:hisoka.darkpool.exit
    struct ExitStorage {
        uint64 hardPausedUntil;
        uint64 nextHardPauseAt;
        uint64 pauseEpoch;
        uint64 kernelSunsetAt;
        bool kernelFrozen;
        bool softPauseLapses;
        mapping(address => HatchFlow) flows;
        uint64 closureEndsAt;
        uint16 suspendedExits;
        address failoverKeystore;
    }
}
