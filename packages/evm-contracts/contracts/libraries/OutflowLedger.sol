// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

import {DarkPool} from "../DarkPool.sol";
import {ExitControls, HATCH_WINDOW, HATCH_RATE_BPS, BPS} from "../exit/ExitControls.sol";
import {ExitQueue} from "../exit/ExitQueue.sol";
import {IPoolGuards} from "../interfaces/IPoolGuards.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {SafeCast} from "@openzeppelin/contracts/utils/math/SafeCast.sol";
import {IAccessControl} from "@openzeppelin/contracts/access/IAccessControl.sol";

/**
 * @title OutflowLedger
 * @notice The pool's outflow meters. The always-on outflow limit: every token that leaves the pool passes `pay`,
 *         which meters each asset's net outflow per UTC day. Net outflow up to the instant budget pays at once; above
 *         it, up to the daily limit, the payout is booked into the exit queue and paid after the queue's fixed delay;
 *         beyond the daily limit it waits for the next window. Every entry credits its window, so capital that leaves
 *         and comes back in the same window frees the room it took. The meter counts the window's cumulative outflow,
 *         never the size of one payout. Under a soft pause the hatch meter also applies (`meterHatchOutflow`).
 * @dev A linked library DarkPool and DarkPoolAdmin delegatecall, on the typed storage pointers DarkPool passes. Floors:
 *      whatever governance configures, the instant budget is at least INSTANT_FLOOR_BPS and the daily limit at least
 *      DAILY_FLOOR_BPS of the asset's pool balance at the window's first touch. A recipient with code (an adaptor, a
 *      router, an executor, an account with delegated code) is paid from the instant budget only, because it handles
 *      its tokens in the same transaction; it never books. `dispatch` serves the IPoolGuards calls through DarkPool's
 *      fallback and routes nothing else.
 */
library OutflowLedger {
    using SafeERC20 for IERC20;

    uint256 internal constant WINDOW = 1 days;
    uint256 internal constant INSTANT_FLOOR_BPS = 200;
    uint256 internal constant DAILY_FLOOR_BPS = 1_000;
    uint256 private constant MAX_AMOUNT = type(uint128).max;
    bytes32 private constant UPGRADER_ROLE = keccak256("UPGRADER_ROLE");

    /// @dev Pay `value` of `asset` from the pool to `to`, at once or through the exit queue, or refuse it with the room
    ///      left and the next window's start. The caller has checked everything else about the payout.
    function pay(
        DarkPool.OutflowStorage storage $,
        address asset,
        address to,
        uint256 value
    ) external {
        DarkPool.OutflowWindow storage w = $.windows[asset];
        _touch(w, IERC20(asset).balanceOf(address(this)));
        (uint256 instantCap, uint256 dailyCap) = _caps(
            $.limits[asset],
            w.base,
            w.inflow
        );
        uint256 total = w.totalOut + value;
        if (total > dailyCap)
            revert DarkPool.DailyOutflowLimitReached(
                asset,
                _room(dailyCap, w.totalOut),
                _nextWindowAt()
            );
        uint256 instant = w.instantOut + value;
        if (instant <= instantCap) {
            w.instantOut = SafeCast.toUint128(instant);
            w.totalOut = SafeCast.toUint128(total);
            IERC20(asset).safeTransfer(to, value);
            return;
        }
        if (to.code.length != 0)
            revert DarkPool.InstantOutflowSpent(
                asset,
                _room(instantCap, w.instantOut),
                _nextWindowAt()
            );
        address queue = $.queue;
        if (queue == address(0)) revert DarkPool.ExitQueueUnset();
        w.totalOut = SafeCast.toUint128(total);
        IERC20(asset).safeTransfer(queue, value);
        ExitQueue(queue).book(asset, to, value);
    }

    /// @dev Credit an entry of `value` of `asset`, which arrived on top of `balanceBefore`, to the current window.
    function credit(
        DarkPool.OutflowStorage storage $,
        address asset,
        uint256 value,
        uint256 balanceBefore
    ) external {
        DarkPool.OutflowWindow storage w = $.windows[asset];
        _touch(w, balanceBefore);
        w.inflow = SafeCast.toUint128(w.inflow + value);
    }

    /// @dev ExitControls calls this only while soft-paused, after `whenHatchOpen`.
    function meterHatchOutflow(
        ExitControls.ExitStorage storage $,
        address asset,
        uint256 value
    ) external {
        (uint256 base, uint256 used, uint256 cap) = _hatchFlow($, asset);
        uint256 window = block.timestamp / HATCH_WINDOW;
        uint256 total = used + value;
        if (total > cap)
            revert ExitControls.HatchOutflowCapped(
                asset,
                cap - used,
                (window + 1) * HATCH_WINDOW
            );
        $.flows[asset] = ExitControls.HatchFlow({
            base: base,
            used: total,
            epoch: $.pauseEpoch,
            window: uint64(window)
        });
    }

    /// @dev DarkPool's fallback: the IPoolGuards calls, and an UnknownSelector refusal for anything else.
    function dispatch(
        DarkPool.OutflowStorage storage $,
        ExitControls.ExitStorage storage e,
        bytes calldata input
    ) external returns (bytes memory) {
        bytes4 selector = bytes4(input);
        if (input.length < 4) revert DarkPool.UnknownSelector(selector);
        bytes calldata args = input[4:];
        if (selector == IPoolGuards.outflowRemaining.selector)
            return _outflowRemaining($, abi.decode(args, (address)));
        if (selector == IPoolGuards.hatchRemaining.selector)
            return abi.encode(_hatchRemaining(e, abi.decode(args, (address))));
        if (selector == IPoolGuards.exitState.selector)
            return
                abi.encode(
                    e.hardPausedUntil,
                    e.nextHardPauseAt,
                    e.pauseEpoch,
                    e.kernelSunsetAt,
                    e.kernelFrozen,
                    e.closureEndsAt,
                    e.suspendedExits
                );
        if (selector == IPoolGuards.outflowLimits.selector) {
            DarkPool.OutflowLimits memory limits = $.limits[
                abi.decode(args, (address))
            ];
            return abi.encode(limits.instant, limits.daily);
        }
        if (selector == IPoolGuards.exitQueue.selector)
            return abi.encode($.queue);
        if (selector == IPoolGuards.setOutflowLimits.selector) {
            _requireGovernance();
            (address asset, uint128 instantBudget, uint128 dailyLimit) = abi
                .decode(args, (address, uint128, uint128));
            if (asset == address(0)) revert DarkPool.ZeroAddress();
            if (instantBudget > dailyLimit)
                revert DarkPool.OutflowLimitsInverted(
                    instantBudget,
                    dailyLimit
                );
            $.limits[asset] = DarkPool.OutflowLimits(instantBudget, dailyLimit);
            emit DarkPool.OutflowLimitsSet(asset, instantBudget, dailyLimit);
            return "";
        }
        if (selector == IPoolGuards.setExitQueue.selector) {
            _requireGovernance();
            address queue = abi.decode(args, (address));
            if (
                queue.code.length == 0 ||
                ExitQueue(queue).pool() != address(this)
            ) revert DarkPool.ExitQueueNotBound(queue);
            emit DarkPool.ExitQueueSet($.queue, queue);
            $.queue = queue;
            return "";
        }
        revert DarkPool.UnknownSelector(selector);
    }

    /// @dev Opens a fresh window on its first touch of the day, with `balance` as the base its floors read.
    function _touch(DarkPool.OutflowWindow storage w, uint256 balance) private {
        uint256 day = block.timestamp / WINDOW;
        if (w.day == day) return;
        w.day = uint64(day);
        w.base = uint128(_capped(balance));
        w.instantOut = 0;
        w.totalOut = 0;
        w.inflow = 0;
    }

    /// @dev The window's instant and daily caps on gross outflow: each configured limit raised to its floor over the
    ///      base, plus the window's entries, held below 2^128 so every stored sum that passes them fits.
    function _caps(
        DarkPool.OutflowLimits memory limits,
        uint256 base,
        uint256 inflow
    ) private pure returns (uint256 instantCap, uint256 dailyCap) {
        instantCap = _capped(
            _max(limits.instant, (base * INSTANT_FLOOR_BPS) / BPS) + inflow
        );
        dailyCap = _capped(
            _max(limits.daily, (base * DAILY_FLOOR_BPS) / BPS) + inflow
        );
    }

    function _outflowRemaining(
        DarkPool.OutflowStorage storage $,
        address asset
    ) private view returns (bytes memory) {
        DarkPool.OutflowWindow memory w = $.windows[asset];
        if (w.day != block.timestamp / WINDOW)
            w = DarkPool.OutflowWindow(
                0,
                uint128(_capped(IERC20(asset).balanceOf(address(this)))),
                0,
                0,
                0
            );
        (uint256 instantCap, uint256 dailyCap) = _caps(
            $.limits[asset],
            w.base,
            w.inflow
        );
        uint256 total = _room(dailyCap, w.totalOut);
        uint256 instant = _room(instantCap, w.instantOut);
        return
            abi.encode(
                instant < total ? instant : total,
                total,
                _nextWindowAt()
            );
    }

    /// @dev Unlimited when not paused, zero while hard-paused, else what the hatch meter leaves in its window.
    function _hatchRemaining(
        ExitControls.ExitStorage storage e,
        address asset
    ) private view returns (uint256) {
        if (block.timestamp < e.hardPausedUntil) return 0;
        if (!DarkPool(payable(address(this))).paused())
            return type(uint256).max;
        (, uint256 used, uint256 cap) = _hatchFlow(e, asset);
        return cap - used;
    }

    /// @dev The flow as of now: a new episode (or an unset base) re-snapshots the balance, a new window resets `used`.
    ///      A base too small to yield a nonzero share releases in full, so dust never stays behind.
    function _hatchFlow(
        ExitControls.ExitStorage storage $,
        address asset
    ) private view returns (uint256 base, uint256 used, uint256 cap) {
        ExitControls.HatchFlow storage f = $.flows[asset];
        if (f.base != 0 && f.epoch == $.pauseEpoch) {
            base = f.base;
            if (f.window == block.timestamp / HATCH_WINDOW) used = f.used;
        } else {
            base = IERC20(asset).balanceOf(address(this));
        }
        cap =
            (base / BPS) *
            HATCH_RATE_BPS +
            ((base % BPS) * HATCH_RATE_BPS) /
            BPS;
        if (cap == 0) cap = base;
    }

    function _requireGovernance() private view {
        if (!IAccessControl(address(this)).hasRole(UPGRADER_ROLE, msg.sender))
            revert IAccessControl.AccessControlUnauthorizedAccount(
                msg.sender,
                UPGRADER_ROLE
            );
    }

    function _nextWindowAt() private view returns (uint256) {
        return (block.timestamp / WINDOW + 1) * WINDOW;
    }

    function _room(uint256 cap, uint256 used) private pure returns (uint256) {
        return cap > used ? cap - used : 0;
    }

    function _max(uint256 a, uint256 b) private pure returns (uint256) {
        return a > b ? a : b;
    }

    function _capped(uint256 amount) private pure returns (uint256) {
        return amount > MAX_AMOUNT ? MAX_AMOUNT : amount;
    }
}
