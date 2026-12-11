// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

import {DarkPool} from "../DarkPool.sol";
// solhint-disable-next-line max-line-length
import {ExitControls, BPS, FREEZE_POWER_LIFETIME, FREEZE_SPACING, FREEZE_WINDOW, HARD_PAUSE_COOLDOWN, HARD_PAUSE_DURATION, HATCH_RATE_BPS, HATCH_WINDOW} from "../exit/ExitControls.sol";
import {EXIT_QUEUE_MAX_DELAY, ExitQueue} from "../exit/ExitQueue.sol";
import {IPoolGuards} from "../interfaces/IPoolGuards.sol";
import {IProofVerifier} from "../interfaces/IProofVerifier.sol";
import {CIRCUIT_DUAL_PROOF} from "./CircuitIds.sol";
import {NoteLib} from "./NoteLib.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {SafeCast} from "@openzeppelin/contracts/utils/math/SafeCast.sol";
import {IAccessControl} from "@openzeppelin/contracts/access/IAccessControl.sol";
import {MerkleProof} from "@openzeppelin/contracts/utils/cryptography/MerkleProof.sol";
import {PausableUpgradeable} from "@openzeppelin/contracts-upgradeable/utils/PausableUpgradeable.sol";

/**
 * @title OutflowLedger
 * @notice The pool's exit guards: the outflow meters, the shared closure episode and the freeze. The always-on
 *         outflow limit: every token that leaves the pool passes `pay`,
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
    bytes32 private constant FREEZER_ROLE = keccak256("FREEZER_ROLE");
    bytes32 private constant PAUSER_ROLE = keccak256("PAUSER_ROLE");
    bytes32 private constant HARD_PAUSER_ROLE = keccak256("HARD_PAUSER_ROLE");

    /// @dev Pay `value` of `asset` from the pool to `to`, at once or through the exit queue, or refuse it with the room
    ///      left and the next window's start. For a payout no proof stands behind (an escrow refund), so the
    ///      second-proof gate never applies. The caller has checked everything else about the payout.
    function pay(
        DarkPool.OutflowStorage storage $,
        address asset,
        address to,
        uint256 value
    ) external {
        if (_meter($, asset, to, value)) _book($, asset, to, value);
    }

    /// @dev As `pay`, for a payout a verified statement of `circuitId` stands behind. While the second-proof gate is
    ///      live (a verifier in the CIRCUIT_DUAL_PROOF slot), a payout that books, outflow above the instant budget,
    ///      consumes the second proof recorded for its statement word by that verifier; while the council's
    ///      suspension of it runs, none books. Outflow inside the instant budget never needs one.
    function payProven(
        DarkPool.OutflowStorage storage $,
        ExitControls.ExitStorage storage e,
        DarkPool.VerifierStorage storage v,
        address asset,
        address to,
        uint256 value,
        uint256 circuitId,
        bytes32[] calldata inputs
    ) external {
        if (!_meter($, asset, to, value)) return;
        address second = v.verifiers[CIRCUIT_DUAL_PROOF];
        if (second != address(0)) {
            _requireSecondProofOpen(e);
            bytes32 word = _secondProofWord(circuitId, inputs);
            if ($.secondProofs[word] != second)
                revert DarkPool.SecondProofRequired(word);
            delete $.secondProofs[word];
        }
        _book($, asset, to, value);
    }

    /// @dev Pays at once inside the instant budget and returns false, or counts the payout and returns true for the
    ///      caller to book it, or refuses it.
    function _meter(
        DarkPool.OutflowStorage storage $,
        address asset,
        address to,
        uint256 value
    ) private returns (bool) {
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
            return false;
        }
        if (to.code.length != 0)
            revert DarkPool.InstantOutflowSpent(
                asset,
                _room(instantCap, w.instantOut),
                _nextWindowAt()
            );
        w.totalOut = SafeCast.toUint128(total);
        return true;
    }

    function _book(
        DarkPool.OutflowStorage storage $,
        address asset,
        address to,
        uint256 value
    ) private {
        address queue = $.queue;
        if (queue == address(0)) revert DarkPool.ExitQueueUnset();
        IERC20(asset).safeTransfer(queue, value);
        ExitQueue(queue).book(asset, to, value);
    }

    /// @dev Refuses while the council's suspension of the second verifier runs (its bit in the episode's mask).
    function _requireSecondProofOpen(
        ExitControls.ExitStorage storage e
    ) private view {
        uint256 until = e.closureEndsAt;
        if (
            (e.suspendedExits >> CIRCUIT_DUAL_PROOF) & 1 != 0 &&
            block.timestamp < until
        ) revert DarkPool.SecondProofSuspended(until);
    }

    function _secondProofWord(
        uint256 circuitId,
        bytes32[] memory inputs
    ) private pure returns (bytes32) {
        return
            bytes32(
                uint256(keccak256(abi.encode(circuitId, inputs))) % NoteLib.FR
            );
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

    /// @dev ExitControls.hardPause, which has set the soft pause when the pool was not paused (a revert here undoes
    ///      it). The soft pause it set lapses with the hard pause; a lapsing soft pause it found (a freeze's) keeps
    ///      lapsing.
    function startHardPause(
        ExitControls.ExitStorage storage e,
        bool wasPaused
    ) external {
        if (block.timestamp < e.hardPausedUntil)
            revert ExitControls.HardPauseCoolingDown(e.nextHardPauseAt);
        if (!wasPaused) e.softPauseLapses = true;
        _holdExits(e);
    }

    function liftHardPause(ExitControls.ExitStorage storage e) external {
        if (block.timestamp >= e.hardPausedUntil)
            revert ExitControls.NotHardPaused();
        e.hardPausedUntil = uint64(block.timestamp);
        if (e.suspendedExits == 0 && e.failoverKeystore == address(0))
            _endClosure(e);
        emit ExitControls.HardPauseLifted(msg.sender);
    }

    /// @dev Joins the running closure episode, or starts one once the cooldown after the last has passed. The start
    ///      clears suspension bits and a failover keystore left from an earlier episode.
    function openClosure(
        ExitControls.ExitStorage storage e
    ) external returns (uint256) {
        return _openClosure(e);
    }

    /// @dev Nothing in the episode runs any more: it ends now and the cooldown restarts from now.
    function endClosure(ExitControls.ExitStorage storage e) external {
        _endClosure(e);
    }

    /// @dev DarkPool's fallback: the IPoolGuards calls, and an UnknownSelector refusal for anything else.
    function dispatch(
        DarkPool.OutflowStorage storage $,
        ExitControls.ExitStorage storage e,
        PausableUpgradeable.PausableStorage storage p,
        DarkPool.VerifierStorage storage v,
        bytes calldata input
    ) external returns (bytes memory) {
        bytes4 selector = bytes4(input);
        if (input.length < 4) revert DarkPool.UnknownSelector(selector);
        bytes calldata args = input[4:];
        DarkPool.FreezeState storage f = $.freeze;
        if (selector == IPoolGuards.freeze.selector) {
            _requireRole(FREEZER_ROLE);
            if (_hasRole(PAUSER_ROLE) || _hasRole(HARD_PAUSER_ROLE))
                revert ExitControls.FreezerHoldsPause(msg.sender);
            _requireFreezable(f);
            (bytes32 trigger, bytes32 evidenceHash) = abi.decode(
                args,
                (bytes32, bytes32)
            );
            _raiseFreeze(f, e, p, trigger, evidenceHash);
            return "";
        }
        if (selector == IPoolGuards.commitFreeze.selector) {
            bytes32 commitment = abi.decode(args, (bytes32));
            if (f.commitBlock[commitment] == 0)
                f.commitBlock[commitment] = block.number;
            emit ExitControls.FreezeCommitted(commitment);
            return "";
        }
        if (selector == IPoolGuards.revealFreeze.selector) {
            _revealFreeze(f, e, p, args);
            return "";
        }
        if (selector == IPoolGuards.unfreeze.selector) {
            if (block.timestamp >= f.until)
                revert ExitControls.FreezeNotRunning();
            bool governance = _hasRole(UPGRADER_ROLE);
            if (!governance) _requireRole(FREEZER_ROLE);
            uint256 nextAt = governance
                ? block.timestamp
                : block.timestamp + FREEZE_SPACING;
            f.until = uint64(block.timestamp);
            f.nextAt = uint64(nextAt);
            emit ExitControls.Unfrozen(msg.sender, nextAt);
            return "";
        }
        if (selector == IPoolGuards.recordSecondProof.selector) {
            (bytes32 word, bytes memory proof) = abi.decode(
                args,
                (bytes32, bytes)
            );
            address second = v.verifiers[CIRCUIT_DUAL_PROOF];
            if (second == address(0)) revert DarkPool.SecondProofOff();
            _requireSecondProofOpen(e);
            if (uint256(word) >= NoteLib.FR)
                revert DarkPool.NonCanonicalField();
            bytes32[] memory statement = new bytes32[](1);
            statement[0] = word;
            if (!IProofVerifier(second).verify(proof, statement))
                revert DarkPool.InvalidProof();
            $.secondProofs[word] = second;
            emit DarkPool.SecondProofRecorded(word, second);
            return "";
        }
        if (selector == IPoolGuards.secondProof.selector)
            return abi.encode($.secondProofs[abi.decode(args, (bytes32))]);
        if (selector == IPoolGuards.secondProofWord.selector) {
            (uint256 circuitId, bytes32[] memory inputs) = abi.decode(
                args,
                (uint256, bytes32[])
            );
            return abi.encode(_secondProofWord(circuitId, inputs));
        }
        if (selector == IPoolGuards.freezeState.selector)
            return abi.encode(f.until, f.nextAt, f.sunsetAt, f.keyRoot);
        if (selector == IPoolGuards.setFreezeSunset.selector) {
            _requireRole(UPGRADER_ROLE);
            uint256 sunsetAt = abi.decode(args, (uint64));
            uint256 latest = f.sunsetAt == 0
                ? block.timestamp + FREEZE_POWER_LIFETIME
                : f.sunsetAt - 1;
            if (sunsetAt == 0 || sunsetAt > latest)
                revert ExitControls.FreezeSunsetRefused(sunsetAt, latest);
            f.sunsetAt = uint64(sunsetAt);
            emit ExitControls.FreezeSunsetSet(sunsetAt);
            return "";
        }
        if (selector == IPoolGuards.setFreezeKeyRoot.selector) {
            _requireRole(UPGRADER_ROLE);
            bytes32 keyRoot = abi.decode(args, (bytes32));
            f.keyRoot = keyRoot;
            emit ExitControls.FreezeKeyRootSet(keyRoot);
            return "";
        }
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
            _requireRole(UPGRADER_ROLE);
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
            _requireRole(UPGRADER_ROLE);
            address queue = abi.decode(args, (address));
            if (
                queue.code.length == 0 ||
                ExitQueue(queue).pool() != address(this) ||
                ExitQueue(queue).delay() > EXIT_QUEUE_MAX_DELAY
            ) revert DarkPool.ExitQueueNotBound(queue);
            emit DarkPool.ExitQueueSet($.queue, queue);
            $.queue = queue;
            return "";
        }
        revert DarkPool.UnknownSelector(selector);
    }

    /// @dev A reveal of both shares of a one-time secret, committed at least one block earlier together with its
    ///      trigger and evidence hash. A secret that passes the Merkle check is spent even when the freeze is refused
    ///      (one running, the spacing, the sunset), so a revealed secret never works twice. The leaf is hashed twice,
    ///      so no inner node of the tree passes as a leaf (OpenZeppelin MerkleProof, sorted pairs).
    function _revealFreeze(
        DarkPool.FreezeState storage f,
        ExitControls.ExitStorage storage e,
        PausableUpgradeable.PausableStorage storage p,
        bytes calldata args
    ) private {
        (
            bytes32 shareOne,
            bytes32 shareTwo,
            bytes32[] memory proof,
            bytes32 trigger,
            bytes32 evidenceHash
        ) = abi.decode(args, (bytes32, bytes32, bytes32[], bytes32, bytes32));
        uint256 committedAt = f.commitBlock[
            keccak256(abi.encode(shareOne, shareTwo, trigger, evidenceHash))
        ];
        if (committedAt == 0 || block.number <= committedAt)
            revert ExitControls.FreezeRevealTooEarly(committedAt);
        bytes32 leaf = keccak256(
            bytes.concat(keccak256(abi.encode(shareOne, shareTwo)))
        );
        if (f.secretUsed[leaf]) revert ExitControls.FreezeSecretSpent(leaf);
        bytes32 keyRoot = f.keyRoot;
        if (keyRoot == bytes32(0) || !MerkleProof.verify(proof, keyRoot, leaf))
            revert ExitControls.FreezeSecretUnknown(leaf);
        f.secretUsed[leaf] = true;
        bool raised = _freezable(f);
        emit ExitControls.FreezeSecretUsed(leaf, raised);
        if (raised) _raiseFreeze(f, e, p, trigger, evidenceHash);
    }

    /// @dev Raises the soft pause as `_pause` does (flag, a fresh pause episode for the hatch, `Paused`) when the pool
    ///      is not paused, marked to lapse at the freeze's end; a pause already in force is left as it is. Then opens
    ///      or joins the closure episode to hold exits, unless a hard pause already holds them or the episode's
    ///      cooldown runs, when the freeze holds only what a soft pause holds.
    function _raiseFreeze(
        DarkPool.FreezeState storage f,
        ExitControls.ExitStorage storage e,
        PausableUpgradeable.PausableStorage storage p,
        bytes32 trigger,
        bytes32 evidenceHash
    ) private {
        if (!DarkPool(payable(address(this))).paused()) {
            p._paused = true;
            e.softPauseLapses = true;
            unchecked {
                ++e.pauseEpoch;
            }
            emit PausableUpgradeable.Paused(msg.sender);
        }
        uint256 until = block.timestamp + FREEZE_WINDOW;
        f.until = uint64(until);
        f.nextAt = uint64(until + FREEZE_SPACING);
        if (
            block.timestamp >= e.hardPausedUntil &&
            (block.timestamp < e.closureEndsAt ||
                block.timestamp >= e.nextHardPauseAt)
        ) _holdExits(e);
        emit ExitControls.Frozen(trigger, evidenceHash, until, msg.sender);
    }

    function _freezable(
        DarkPool.FreezeState storage f
    ) private view returns (bool) {
        return
            block.timestamp < f.sunsetAt &&
            block.timestamp >= f.nextAt &&
            block.timestamp >= f.until;
    }

    function _requireFreezable(DarkPool.FreezeState storage f) private view {
        if (!_freezable(f))
            revert ExitControls.FreezeUnavailable(
                f.sunsetAt,
                f.nextAt,
                f.until
            );
    }

    /// @dev Opens or joins the closure episode and holds every exit to its end.
    function _holdExits(ExitControls.ExitStorage storage e) private {
        uint256 until = _openClosure(e);
        e.hardPausedUntil = uint64(until);
        emit ExitControls.HardPaused(msg.sender, until);
    }

    function _openClosure(
        ExitControls.ExitStorage storage e
    ) private returns (uint256 until) {
        until = e.closureEndsAt;
        if (block.timestamp < until) return until;
        uint256 next = e.nextHardPauseAt;
        if (block.timestamp < next)
            revert ExitControls.HardPauseCoolingDown(next);
        until = block.timestamp + HARD_PAUSE_DURATION;
        e.closureEndsAt = uint64(until);
        e.nextHardPauseAt = uint64(until + HARD_PAUSE_COOLDOWN);
        e.suspendedExits = 0;
        e.failoverKeystore = address(0);
    }

    function _endClosure(ExitControls.ExitStorage storage e) private {
        e.closureEndsAt = uint64(block.timestamp);
        e.nextHardPauseAt = uint64(block.timestamp + HARD_PAUSE_COOLDOWN);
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

    function _hasRole(bytes32 role) private view returns (bool) {
        return IAccessControl(address(this)).hasRole(role, msg.sender);
    }

    function _requireRole(bytes32 role) private view {
        if (!_hasRole(role))
            revert IAccessControl.AccessControlUnauthorizedAccount(
                msg.sender,
                role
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
