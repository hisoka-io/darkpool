// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

/// @notice The guard calls DarkPool serves through its fallback (OutflowLedger.dispatch): the outflow ledger's
///         settings and views, and the exit views. Their errors and events are declared on DarkPool and ExitControls,
///         whose address raises and emits them.
interface IPoolGuards {
    /// @notice Set `asset`'s instant budget and daily limit, in raw token units per UTC day of net outflow. Each is
    ///         raised to its floor share of the asset's pool balance at the window's first touch when it is lower; zero
    ///         leaves the floors alone in force. Governance only (UPGRADER_ROLE, the timelock).
    function setOutflowLimits(
        address asset,
        uint128 instantBudget,
        uint128 dailyLimit
    ) external;

    /// @notice Point later bookings at `queue`, an ExitQueue bound to this pool. Earlier bookings stay where they
    ///         are. Governance only (UPGRADER_ROLE, the timelock).
    function setExitQueue(address queue) external;

    /// @notice The configured instant budget and daily limit of `asset`; zero means the floor alone.
    function outflowLimits(
        address asset
    ) external view returns (uint128 instantBudget, uint128 dailyLimit);

    /// @notice The queue later bookings go to; zero until governance sets one.
    function exitQueue() external view returns (address);

    /// @notice What `asset` can still leave in the current window: at once, in total (at once plus booked), and when
    ///         the next window starts (unix seconds).
    function outflowRemaining(
        address asset
    )
        external
        view
        returns (uint256 instant, uint256 total, uint256 nextWindowAt);

    /// @notice What `asset` can still leave through the hatch in the current window: unlimited when not paused, zero
    ///         while hard-paused.
    function hatchRemaining(address asset) external view returns (uint256);

    /// @notice Pause and freeze state: hard pause end, earliest next closure episode (hard pause or exit suspension),
    ///         soft-pause episode counter, earliest kernel freeze, whether the kernel is frozen, the end of the running
    ///         or last closure episode, and the exit circuits suspended in it (bit c is circuit c).
    function exitState()
        external
        view
        returns (
            uint256 hardPausedUntil,
            uint256 nextHardPauseAt,
            uint256 pauseEpoch,
            uint256 kernelSunsetAt,
            bool kernelFrozen,
            uint256 closureEndsAt,
            uint256 suspendedExits
        );
}
