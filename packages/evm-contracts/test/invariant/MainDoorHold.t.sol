// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

import {DarkPool} from "../../contracts/DarkPool.sol";
import {ExitControls} from "../../contracts/exit/ExitControls.sol";
import {PausableUpgradeable} from "@openzeppelin/contracts-upgradeable/utils/PausableUpgradeable.sol";
import {GuardsFixture} from "./GuardsFixture.sol";

/**
 * @dev The main-door hold on a stub-verified pool bound to a real verifier registry: raised by anyone once the
 *      registry declares a cryptographic emergency, once per declaration; non-exits held while it runs, exits inside
 *      the shared closure episode; ended by governance alone, through the release and never through an unpause.
 */
contract MainDoorHoldTest is GuardsFixture {
    uint256 internal constant EPISODE = 72 hours;
    address internal constant ANYONE = address(0xA0);

    function setUp() public override {
        super.setUp();
        deposit(20_000e18);
        vm.warp(block.timestamp + 1 days);
    }

    function _declare() internal returns (uint256 declaredAt) {
        vm.prank(GUARDIAN);
        registry.declareCryptographicEmergency();
        declaredAt = block.timestamp;
    }

    function _hold() internal {
        vm.prank(ANYONE);
        guards.holdMainDoor();
    }

    function test_holdNeedsADeclaration() public {
        vm.prank(ANYONE);
        (bool ok, bytes memory err) = address(pool).call(
            abi.encodeCall(guards.holdMainDoor, ())
        );
        require(
            !ok && selectorOf(err) == DarkPool.NoEmergencyDeclared.selector,
            "a hold without a declaration"
        );
        require(!pool.paused(), "paused without a declaration");
    }

    function test_holdHoldsNonExitsAndExitsInsideTheEpisode() public {
        uint256 declaredAt = _declare();
        uint256 t0 = block.timestamp;
        _hold();
        (uint256 since, uint256 keyedOn, bool pausedByHold) = guards
            .mainDoorHold();
        require(since == t0 && keyedOn == declaredAt, "hold record");
        require(pausedByHold && pool.paused(), "non-exits not held");
        require(
            selectorOf(tryDeposit(1e18)) ==
                bytes4(keccak256("EnforcedPause()")),
            "a deposit passed the hold"
        );
        require(
            selectorOf(withdrawErr(EOA, 1e18)) ==
                ExitControls.HardPauseActive.selector,
            "an exit passed inside the episode"
        );
        vm.warp(t0 + EPISODE);
        require(withdrawErr(EOA, 1e18).length == 0, "exit held past 72 h");
        require(pool.paused(), "the hold lapsed with the episode");
        vm.warp(t0 + 30 days);
        require(pool.paused(), "the hold lapsed by itself");
    }

    function test_holdOncePerDeclarationAndOnlyGovernanceEndsIt() public {
        uint256 declaredAt = _declare();
        _hold();
        _hold();
        vm.prank(COUNCIL);
        (bool ok, ) = address(pool).call(
            abi.encodeCall(guards.releaseMainDoor, ())
        );
        require(!ok, "the council ended the hold");
        vm.prank(GUARDIAN);
        (ok, ) = address(pool).call(abi.encodeCall(guards.releaseMainDoor, ()));
        require(!ok, "the guardian ended the hold");
        vm.warp(block.timestamp + EPISODE);
        guards.releaseMainDoor();
        require(!pool.paused(), "release left the hold's pause");
        (uint256 since, , ) = guards.mainDoorHold();
        require(since == 0, "hold still recorded");
        vm.prank(ANYONE);
        bytes memory err;
        (ok, err) = address(pool).call(abi.encodeCall(guards.holdMainDoor, ()));
        require(
            !ok &&
                keccak256(err) ==
                keccak256(
                    abi.encodeWithSelector(
                        DarkPool.EmergencyHoldReleased.selector,
                        declaredAt
                    )
                ),
            "a released declaration held again"
        );
        (ok, err) = address(pool).call(
            abi.encodeCall(guards.releaseMainDoor, ())
        );
        require(
            !ok && selectorOf(err) == DarkPool.MainDoorNotHeld.selector,
            "released twice"
        );
    }

    function _expectUnpauseHeld(uint256 since) internal {
        (bool ok, bytes memory err) = address(pool).call(
            abi.encodeCall(pool.unpause, ())
        );
        require(
            !ok &&
                keccak256(err) ==
                keccak256(
                    abi.encodeWithSelector(
                        DarkPool.MainDoorStillHeld.selector,
                        since
                    )
                ),
            "governance unpaused under a standing hold"
        );
        require(pool.paused(), "the pool left its pause under the hold");
    }

    /// @dev Past the episode no hard pause refuses the unpause; the standing hold does, and only the release ends it.
    function test_unpauseRefusedWhileTheHoldStands() public {
        _declare();
        uint256 t0 = block.timestamp;
        _hold();
        vm.warp(t0 + EPISODE);
        _expectUnpauseHeld(t0);
        require(
            selectorOf(tryDeposit(1e18)) ==
                bytes4(keccak256("EnforcedPause()")),
            "a deposit passed the hold after the refused unpause"
        );
        guards.releaseMainDoor();
        require(!pool.paused(), "release left the hold's pause");
        require(
            tryDeposit(1e18).length == 0,
            "a deposit refused after release"
        );
    }

    /// @dev A hold raised in the episode's cooldown holds no exit, so no hard pause stands to refuse the unpause.
    function test_unpauseRefusedForAHoldInTheCooldown() public {
        vm.prank(COUNCIL);
        pool.hardPause();
        vm.prank(COUNCIL);
        pool.liftHardPause();
        _declare();
        uint256 t0 = block.timestamp;
        _hold();
        require(
            withdrawErr(EOA, 1e18).length == 0,
            "the cooldown hold held an exit"
        );
        _expectUnpauseHeld(t0);
        guards.releaseMainDoor();
        require(!pool.paused(), "release left the hold's pause");
    }

    /// @dev A pause the hold found stays through the hold and the release; the unpause then ends it as before.
    function test_unpauseRefusedOverAPauseTheHoldFound() public {
        vm.prank(GUARDIAN);
        pool.pause();
        _declare();
        uint256 t0 = block.timestamp;
        _hold();
        (, , bool pausedByHold) = guards.mainDoorHold();
        require(!pausedByHold, "the guardian's pause is not the hold's");
        vm.warp(t0 + EPISODE);
        _expectUnpauseHeld(t0);
        guards.releaseMainDoor();
        require(pool.paused(), "release lifted a pause the hold found");
        vm.expectEmit(address(pool));
        emit PausableUpgradeable.Unpaused(address(this));
        pool.unpause();
        require(!pool.paused(), "unpause after the release");
    }

    /// @dev A lapsing pause the hold found (a hard pause's) stops lapsing under the hold; past the episode the
    ///      unpause is refused, and the release lifts that pause like one the hold set.
    function test_releaseLiftsALapsingPauseTheHoldFound() public {
        vm.prank(COUNCIL);
        pool.hardPause();
        _declare();
        uint256 t0 = block.timestamp;
        _hold();
        (, , bool pausedByHold) = guards.mainDoorHold();
        require(!pausedByHold, "the hard pause's pause is not the hold's");
        vm.warp(t0 + EPISODE);
        _expectUnpauseHeld(t0);
        vm.expectEmit(address(pool));
        emit PausableUpgradeable.Unpaused(address(this));
        guards.releaseMainDoor();
        require(!pool.paused(), "release left a lapsing pause the hold found");
    }

    /// @dev With no hold the unpause keeps its other refusals: under a running hard pause, and with no pause in force
    ///      (a hard pause's lapsed soft pause included).
    function test_unpauseKeepsTheHardPauseAndNeedsAPause() public {
        bytes4 expectedPause = bytes4(keccak256("ExpectedPause()"));
        (bool ok, bytes memory err) = address(pool).call(
            abi.encodeCall(pool.unpause, ())
        );
        require(
            !ok && selectorOf(err) == expectedPause,
            "unpaused an unpaused pool"
        );
        uint256 t0 = block.timestamp;
        vm.prank(COUNCIL);
        pool.hardPause();
        (ok, err) = address(pool).call(abi.encodeCall(pool.unpause, ()));
        require(
            !ok &&
                keccak256(err) ==
                keccak256(
                    abi.encodeWithSelector(
                        ExitControls.HardPauseActive.selector,
                        t0 + EPISODE
                    )
                ),
            "unpaused under a running hard pause"
        );
        require(pool.paused(), "the hard pause's soft pause lifted");
        vm.warp(t0 + EPISODE);
        (ok, err) = address(pool).call(abi.encodeCall(pool.unpause, ()));
        require(
            !ok && selectorOf(err) == expectedPause,
            "unpaused a lapsed pause"
        );
        vm.prank(GUARDIAN);
        pool.pause();
        vm.expectEmit(address(pool));
        emit PausableUpgradeable.Unpaused(address(this));
        pool.unpause();
        require(!pool.paused(), "unpause left the guardian's pause");
    }

    /// @dev Released while the episode it opened still runs: the pause lapses with the exit hold instead of lifting
    ///      under it.
    function test_releaseInsideTheEpisodeLapsesWithIt() public {
        _declare();
        uint256 t0 = block.timestamp;
        _hold();
        guards.releaseMainDoor();
        require(pool.paused(), "lifted under a running exit hold");
        vm.warp(t0 + EPISODE);
        require(!pool.paused(), "outlived the episode");
    }

    /// @dev A freeze running when the hold comes stops lapsing while the hold runs, and lapses again on release.
    function test_holdOverAFreezeStandsThenLapsesWithIt() public {
        vm.prank(SAFE);
        guards.freeze(keccak256("C1"), keccak256("evidence"));
        uint256 t0 = block.timestamp;
        _declare();
        _hold();
        (, , bool pausedByHold) = guards.mainDoorHold();
        require(!pausedByHold, "the freeze's pause is not the hold's");
        vm.warp(t0 + 8 days);
        require(pool.paused(), "the freeze lapsed under the hold");
        guards.releaseMainDoor();
        require(!pool.paused(), "the freeze outlived its window");
    }
}
