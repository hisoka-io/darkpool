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

/// @dev The verifier registry's declaration the main-door hold keys on.
interface IEmergencyDeclaration {
    function cryptographicEmergencySince() external view returns (uint64);
}

/**
 * @title OutflowLedger
 * @notice The pool's exit guards: the outflow meters, the shared closure episode and the freeze. The always-on
 *         outflow limit: every token that leaves the pool passes `pay`,
 *         which meters each asset's net outflow per UTC day. Net outflow up to the instant budget pays at once; above
 *         it, up to the daily limit, the payout is booked into the exit queue and paid after the queue's fixed delay;
 *         beyond the daily limit it waits for the next window. Every entry credits its window, so capital that leaves
 *         and comes back in the same window frees the room it took. The meter counts the window's cumulative outflow,
 *         never the size of one payout. Under a soft pause the hatch meter also applies (`_meterHatchOutflow`). A
 *         declared cryptographic emergency holds the main door (`holdMainDoor`), and the hash-only exit pays through
 *         the same windows (`payHashExit`).
 * @dev A linked library DarkPool and DarkPoolAdmin delegatecall, on the typed storage pointers DarkPool passes. Floors:
 *      whatever governance configures, the instant budget is at least INSTANT_FLOOR_BPS and the daily limit at least
 *      DAILY_FLOOR_BPS of the asset's pool balance at the window's first touch. A recipient with code (an adaptor, a
 *      router, an executor, an account with delegated code) is paid from the instant budget only, because it handles
 *      its tokens in the same transaction; it books only when the withdraw's proof binds a payment without a call.
 *      `dispatch` serves the IPoolGuards calls through DarkPool's fallback and routes nothing else.
 */
library OutflowLedger {
    using SafeERC20 for IERC20;

    uint256 internal constant WINDOW = 1 days;
    uint256 internal constant INSTANT_FLOOR_BPS = 200;
    uint256 internal constant DAILY_FLOOR_BPS = 1_000;
    /// @dev The share of each window's daily limit proof-verified payouts leave to hash exits while a main-door hold
    ///      stands, so a forged proof never takes a window ahead of the owners leaving by the hash door.
    uint256 internal constant HASH_EXIT_RESERVE_BPS = 5_000;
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
        if (_meter($, asset, to, value, false, false))
            _book($, asset, to, value);
    }

    /// @dev As `pay`, for the payout of a verified withdraw statement of `circuitId`: word 7 of `asset` to word 6. With
    ///      `mayQueue` it books for a recipient with code too, since its proof binds a payment without a call; with
    ///      `hatch`, under a soft pause, it passes the hatch meter first. While the second-proof gate is live (a
    ///      verifier in the CIRCUIT_DUAL_PROOF slot), a payout that books, outflow above the instant budget, consumes
    ///      the second proof recorded for its statement word by that verifier; while the council's suspension of it
    ///      runs, none books. Outflow inside the instant budget never needs one.
    function payProven(
        DarkPool.OutflowStorage storage $,
        ExitControls.ExitStorage storage e,
        DarkPool.VerifierStorage storage v,
        address asset,
        uint256 circuitId,
        bytes32[] calldata inputs,
        bool mayQueue,
        bool hatch
    ) external {
        address to = address(uint160(uint256(inputs[6])));
        uint256 value = uint256(inputs[7]);
        if (hatch) _meterHatchOutflow(e, asset, value);
        if (!_meter($, asset, to, value, true, mayQueue)) return;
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

    /// @dev Pays a hash-only exit's `amount` of `asset` to `to` as far as the guards allow and returns what it paid,
    ///      never reverting for lack of room. It draws on the asset's window like every payout, and on the hatch meter
    ///      under a soft pause outside a hard pause, but on no closure budget: no pause, freeze or hold stops it. The
    ///      part inside the instant budget pays at once, `feeBps` of that part to `feeTo`; the rest, up to the daily
    ///      limit, is booked into the exit queue for `to`, but only after the same call made a transfer to `to` (the
    ///      at-once part, or a zero-value transfer once the instant budget is spent), so a payout that cannot receive
    ///      never sits in the queue. A refused transfer to `to` pays nothing and returns 0. No second proof applies (a
    ///      hash exit has no proof statement) and no recipient code gate (the owner bound the payout). While a
    ///      main-door hold stands, proof-verified payouts leave HASH_EXIT_RESERVE_BPS of each window's daily limit to
    ///      hash exits. Wait bound: with hash exits the asset's only outflow, an owed amount A has left after at most
    ///      ceil(A / L) windows, L the asset's daily limit as the window computes it (ceil(A / I) for a token that
    ///      refuses zero-value transfers, I its instant budget), and its booked parts pay one queue delay (at most
    ///      72 h) after their window. Beside proof-verified payouts under a hold, L is at least the reserved share.
    function payHashExit(
        DarkPool.OutflowStorage storage $,
        ExitControls.ExitStorage storage e,
        address asset,
        address to,
        uint256 amount,
        address feeTo,
        uint256 feeBps
    ) external returns (uint256 paid) {
        DarkPool.OutflowWindow storage w = $.windows[asset];
        (uint256 atOnce, uint256 part, bool hatch) = _hashExitRoom(
            $,
            e,
            w,
            asset,
            amount
        );
        if (part == 0) return 0;
        uint256 fee = (atOnce * feeBps) / BPS;
        if (!_tryTransfer(asset, to, atOnce - fee)) return 0;
        uint256 booked = $.queue == address(0) ? 0 : part - atOnce;
        paid = atOnce + booked;
        w.instantOut = SafeCast.toUint128(w.instantOut + atOnce);
        w.totalOut = SafeCast.toUint128(w.totalOut + paid);
        if (hatch) _countHatch(e, asset, paid);
        if (fee != 0) IERC20(asset).safeTransfer(feeTo, fee);
        if (booked != 0) _book($, asset, to, booked);
    }

    /// @dev A hash exit's share of the window: what pays at once (inside the instant budget), what it may take in all
    ///      (inside the daily limit and, under a soft pause outside a hard pause, the hatch), and whether the hatch
    ///      applies.
    function _hashExitRoom(
        DarkPool.OutflowStorage storage $,
        ExitControls.ExitStorage storage e,
        DarkPool.OutflowWindow storage w,
        address asset,
        uint256 amount
    ) private returns (uint256 atOnce, uint256 part, bool hatch) {
        _touch(w, IERC20(asset).balanceOf(address(this)));
        (uint256 instantCap, uint256 dailyCap) = _caps(
            $.limits[asset],
            w.base,
            w.inflow
        );
        part = _min(amount, _room(dailyCap, w.totalOut));
        hatch =
            block.timestamp >= e.hardPausedUntil &&
            DarkPool(payable(address(this))).paused();
        if (hatch) {
            (, uint256 used, uint256 cap) = _hatchFlow(e, asset);
            part = _min(part, cap - used);
        }
        atOnce = _min(part, _room(instantCap, w.instantOut));
    }

    function _countHatch(
        ExitControls.ExitStorage storage e,
        address asset,
        uint256 value
    ) private {
        (uint256 base, uint256 used, ) = _hatchFlow(e, asset);
        e.flows[asset] = ExitControls.HatchFlow({
            base: base,
            used: used + value,
            epoch: e.pauseEpoch,
            window: uint64(block.timestamp / HATCH_WINDOW)
        });
    }

    /// @dev A transfer that reports refusal instead of reverting: a call that fails, returns false, or reaches no code.
    function _tryTransfer(
        address asset,
        address to,
        uint256 value
    ) private returns (bool) {
        (bool ok, bytes memory ret) = asset.call(
            abi.encodeCall(IERC20.transfer, (to, value))
        );
        return
            ok &&
            (
                ret.length == 0
                    ? asset.code.length != 0
                    : abi.decode(ret, (bool))
            );
    }

    /// @dev Holds the main door for a hash-door opening: keyed on the registry's declaration `declaredAt` when the
    ///      opening comes from it, zero for an opening no declaration keys (the council's, a canary's).
    function holdMainDoorFor(
        DarkPool.OutflowStorage storage $,
        ExitControls.ExitStorage storage e,
        PausableUpgradeable.PausableStorage storage p,
        uint64 declaredAt
    ) external {
        _holdMainDoor($.hold, e, p, declaredAt);
    }

    /// @dev ExitControls.unpause on the pool: lifts the soft pause as `_unpause` does, refused while a hard pause runs
    ///      or a main-door hold stands, so the hold ends only through `releaseMainDoor` and a standing hold always
    ///      keeps the pool paused.
    function unpause(
        DarkPool.OutflowStorage storage $,
        ExitControls.ExitStorage storage e,
        PausableUpgradeable.PausableStorage storage p
    ) external {
        uint256 until = e.hardPausedUntil;
        if (block.timestamp < until) revert ExitControls.HardPauseActive(until);
        uint256 since = $.hold.since;
        if (since != 0) revert DarkPool.MainDoorStillHeld(since);
        if (!DarkPool(payable(address(this))).paused())
            revert PausableUpgradeable.ExpectedPause();
        p._paused = false;
        emit PausableUpgradeable.Unpaused(msg.sender);
    }

    /// @dev Ends the main-door hold for a closed hash-door opening; returns false when none runs.
    function releaseMainDoorFor(
        DarkPool.OutflowStorage storage $,
        ExitControls.ExitStorage storage e,
        PausableUpgradeable.PausableStorage storage p
    ) external returns (bool) {
        return _releaseMainDoor($.hold, $.freeze, e, p);
    }

    /// @dev Pays at once inside the instant budget and returns false, or counts the payout and returns true for the
    ///      caller to book it, or refuses it. A `proven` payout while a main-door hold stands may fill the window only
    ///      up to the daily limit less the hash exits' reserved share.
    function _meter(
        DarkPool.OutflowStorage storage $,
        address asset,
        address to,
        uint256 value,
        bool proven,
        bool mayQueue
    ) private returns (bool) {
        DarkPool.OutflowWindow storage w = $.windows[asset];
        _touch(w, IERC20(asset).balanceOf(address(this)));
        (uint256 instantCap, uint256 dailyCap) = _caps(
            $.limits[asset],
            w.base,
            w.inflow
        );
        if (proven && $.hold.since != 0)
            dailyCap -= (dailyCap * HASH_EXIT_RESERVE_BPS) / BPS;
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
        if (to.code.length != 0 && !mayQueue)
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

    function _meterHatchOutflow(
        ExitControls.ExitStorage storage $,
        address asset,
        uint256 value
    ) private {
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
        if (selector == IPoolGuards.holdMainDoor.selector) {
            uint64 declaredAt = IEmergencyDeclaration(v.registry)
                .cryptographicEmergencySince();
            if (declaredAt == 0) revert DarkPool.NoEmergencyDeclared();
            _holdMainDoor($.hold, e, p, declaredAt);
            return "";
        }
        if (selector == IPoolGuards.releaseMainDoor.selector) {
            _requireRole(UPGRADER_ROLE);
            if (!_releaseMainDoor($.hold, f, e, p))
                revert DarkPool.MainDoorNotHeld();
            return "";
        }
        if (selector == IPoolGuards.mainDoorHold.selector) {
            DarkPool.MainDoorHold storage h = $.hold;
            return abi.encode(h.since, h.declaredAt, h.pausedByHold);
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

    /// @dev Raises the hold: the soft pause stands while it runs (a lapsing pause found in force stops lapsing), and
    ///      proof-verified exits wait to the end of the closure episode it opens or joins, unless a hard pause already
    ///      holds them or the episode's cooldown runs. A declaration's hold is raised once: while it runs a second
    ///      call changes nothing, and once released that declaration never raises it again.
    function _holdMainDoor(
        DarkPool.MainDoorHold storage h,
        ExitControls.ExitStorage storage e,
        PausableUpgradeable.PausableStorage storage p,
        uint64 declaredAt
    ) private {
        if (declaredAt != 0) {
            if (h.declaredAt == declaredAt) {
                if (h.since != 0) return;
                revert DarkPool.EmergencyHoldReleased(declaredAt);
            }
            h.declaredAt = declaredAt;
        }
        if (h.since != 0) return;
        h.since = uint64(block.timestamp);
        if (DarkPool(payable(address(this))).paused()) {
            h.pausedByHold = false;
            h.foundLapsing = e.softPauseLapses;
        } else {
            p._paused = true;
            unchecked {
                ++e.pauseEpoch;
            }
            emit PausableUpgradeable.Paused(msg.sender);
            h.pausedByHold = true;
            h.foundLapsing = false;
        }
        e.softPauseLapses = false;
        if (
            block.timestamp >= e.hardPausedUntil &&
            (block.timestamp < e.closureEndsAt ||
                block.timestamp >= e.nextHardPauseAt)
        ) _holdExits(e);
        emit DarkPool.MainDoorHeld(msg.sender, declaredAt, e.hardPausedUntil);
    }

    /// @dev Ends the hold. A pause the hold set, or a lapsing one it found, lapses with a hard pause or freeze still
    ///      running and otherwise lifts now; any other pause stays. Returns false when no hold runs.
    function _releaseMainDoor(
        DarkPool.MainDoorHold storage h,
        DarkPool.FreezeState storage f,
        ExitControls.ExitStorage storage e,
        PausableUpgradeable.PausableStorage storage p
    ) private returns (bool) {
        if (h.since == 0) return false;
        bool lapsing = h.pausedByHold || h.foundLapsing;
        h.since = 0;
        h.pausedByHold = false;
        h.foundLapsing = false;
        if (lapsing) {
            if (
                block.timestamp < e.hardPausedUntil || block.timestamp < f.until
            ) {
                e.softPauseLapses = true;
            } else if (p._paused) {
                p._paused = false;
                emit PausableUpgradeable.Unpaused(msg.sender);
            }
        }
        emit DarkPool.MainDoorReleased(msg.sender);
        return true;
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

    function _min(uint256 a, uint256 b) private pure returns (uint256) {
        return a < b ? a : b;
    }

    function _capped(uint256 amount) private pure returns (uint256) {
        return amount > MAX_AMOUNT ? MAX_AMOUNT : amount;
    }
}
