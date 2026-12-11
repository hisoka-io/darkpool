// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

import {DarkPool} from "../../contracts/DarkPool.sol";
import {ExitControls} from "../../contracts/exit/ExitControls.sol";
import {ExitQueue} from "../../contracts/exit/ExitQueue.sol";
import {GuardsFixture} from "./GuardsFixture.sol";

/**
 * @dev The freeze on a stub-verified pool: a lapsing soft pause whose exit hold stays inside the shared closure
 *      episode, raised by the freeze Safe or by a committed two-share secret, spaced, ended early and sunset.
 */
contract FreezeTest is GuardsFixture {
    uint256 internal constant WINDOW = 8 days;
    uint256 internal constant SPACING = 7 days;
    uint256 internal constant EPISODE = 72 hours;
    bytes32 internal constant TRIGGER = keccak256("C1");
    bytes32 internal constant EVIDENCE = keccak256("evidence bundle");

    function setUp() public override {
        super.setUp();
        deposit(20_000e18);
        vm.warp(block.timestamp + 1 days);
    }

    function _freeze() internal {
        vm.prank(SAFE);
        guards.freeze(TRIGGER, EVIDENCE);
    }

    function _epoch() internal view returns (uint256 epoch) {
        (, , epoch, , , , ) = guards.exitState();
    }

    function test_freezeHoldsExitsForTheEpisodeAndNonExitsForTheWindow()
        public
    {
        uint256 t0 = block.timestamp;
        uint256 epoch = _epoch();
        _freeze();
        require(pool.paused(), "the freeze did not pause");
        require(_epoch() == epoch + 1, "the freeze kept a stale hatch base");
        (uint256 hardPausedUntil, , , , , uint256 closureEndsAt, ) = guards
            .exitState();
        require(
            hardPausedUntil == t0 + EPISODE && closureEndsAt == t0 + EPISODE,
            "the freeze held exits outside one episode"
        );
        require(
            selectorOf(withdrawErr(EOA, 1e18)) ==
                ExitControls.HardPauseActive.selector,
            "an exit passed during the episode"
        );
        vm.warp(t0 + EPISODE);
        require(
            withdrawErr(EOA, 1e18).length == 0,
            "an exit stayed held past the episode"
        );
        require(
            selectorOf(withdrawErr(EOA, 2_100e18)) ==
                ExitControls.HatchOutflowCapped.selector,
            "the hatch meter stopped binding under the freeze"
        );
        require(
            tryDeposit(1e18).length != 0,
            "a deposit passed during the freeze"
        );
        vm.warp(t0 + WINDOW - 1);
        require(pool.paused(), "the freeze lapsed early");
        vm.warp(t0 + WINDOW);
        require(!pool.paused(), "the freeze outlived its window");
        require(tryDeposit(1e18).length == 0, "deposits stayed held");
    }

    function test_earlyUnfreezeKeepsTheExitHoldToItsEnd() public {
        uint256 t0 = block.timestamp;
        _freeze();
        vm.warp(t0 + 1 hours);
        vm.prank(SAFE);
        guards.unfreeze();
        require(
            selectorOf(withdrawErr(EOA, 1e18)) ==
                ExitControls.HardPauseActive.selector,
            "an early end opened exits inside the episode"
        );
        (, uint64 nextFreezeAt, , ) = guards.freezeState();
        require(
            nextFreezeAt == t0 + 1 hours + SPACING,
            "the Safe's early end skipped the spacing"
        );
        vm.warp(t0 + EPISODE);
        require(!pool.paused(), "the pause outlived the episode");
        vm.warp(nextFreezeAt - 1);
        vm.prank(SAFE);
        (bool ok, ) = address(pool).call(
            abi.encodeCall(guards.freeze, (TRIGGER, EVIDENCE))
        );
        require(!ok, "a freeze started inside the spacing");
        vm.warp(nextFreezeAt);
        _freeze();
    }

    function test_hardPauseLateInAFreezeBindsPastTheLapse() public {
        vm.prank(COUNCIL);
        pool.hardPause();
        vm.prank(COUNCIL);
        pool.liftHardPause();
        uint256 t0 = block.timestamp;
        _freeze();
        require(
            withdrawErr(EOA, 1e18).length == 0,
            "a freeze in the episode cooldown held exits"
        );
        require(
            tryDeposit(1e18).length != 0,
            "a freeze in the cooldown left deposits open"
        );
        vm.warp(t0 + 7 days + 12 hours);
        vm.prank(COUNCIL);
        pool.hardPause();
        vm.warp(t0 + WINDOW + 1 hours);
        require(
            selectorOf(withdrawErr(EOA, 1e18)) ==
                ExitControls.HardPauseActive.selector,
            "the hard pause stopped binding when the freeze lapsed"
        );
        vm.warp(t0 + 7 days + 12 hours + EPISODE);
        require(
            !pool.paused(),
            "a lasting soft pause outlived the freeze and the hard pause"
        );
    }

    function test_pauserAdoptsThePauseDuringAFreeze() public {
        uint256 t0 = block.timestamp;
        _freeze();
        vm.warp(t0 + 80 hours);
        vm.prank(GUARDIAN);
        pool.pause();
        vm.warp(t0 + WINDOW + 1);
        require(pool.paused(), "the pauser's pause lapsed with the freeze");
    }

    function test_freezeOverASoftPauseKeepsIt() public {
        vm.prank(GUARDIAN);
        pool.pause();
        uint256 epoch = _epoch();
        _freeze();
        require(_epoch() == epoch, "the freeze replaced a running pause");
        vm.warp(block.timestamp + WINDOW + 1);
        require(pool.paused(), "the freeze ended the pauser's soft pause");
    }

    function test_onlyTheSafeOrGovernanceRaisesOrEnds() public {
        address[3] memory others = [COUNCIL, GUARDIAN, EOA];
        for (uint256 i; i < others.length; ++i) {
            vm.prank(others[i]);
            (bool ok, ) = address(pool).call(
                abi.encodeCall(guards.freeze, (TRIGGER, EVIDENCE))
            );
            require(!ok, "a holder other than the freeze Safe froze");
        }
        _freeze();
        for (uint256 i; i < others.length; ++i) {
            vm.prank(others[i]);
            (bool ok, ) = address(pool).call(
                abi.encodeCall(guards.unfreeze, ())
            );
            require(!ok, "a holder other than the Safe or governance ended it");
        }
        guards.unfreeze();
        (uint64 until, uint64 nextFreezeAt, , ) = guards.freezeState();
        require(
            until == block.timestamp && nextFreezeAt == block.timestamp,
            "governance's early end kept the spacing"
        );
    }

    function test_aFreezeLapsesIntoItsSpacingAndEndsAtTheSunset() public {
        uint256 t0 = block.timestamp;
        _freeze();
        (bool ok, ) = address(pool).call(
            abi.encodeCall(guards.freeze, (TRIGGER, EVIDENCE))
        );
        require(!ok, "a second freeze started while one ran");
        vm.warp(t0 + WINDOW + SPACING - 1);
        vm.prank(SAFE);
        (ok, ) = address(pool).call(
            abi.encodeCall(guards.freeze, (TRIGGER, EVIDENCE))
        );
        require(!ok, "a freeze started inside the spacing after a lapse");
        vm.warp(t0 + WINDOW + SPACING);
        _freeze();
        guards.unfreeze();
        (, , uint64 sunsetAt, ) = guards.freezeState();
        (ok, ) = address(pool).call(
            abi.encodeCall(guards.setFreezeSunset, (sunsetAt))
        );
        require(!ok, "the sunset was set again without moving earlier");
        guards.setFreezeSunset(uint64(block.timestamp + 1 days));
        vm.warp(block.timestamp + 1 days);
        vm.prank(SAFE);
        (ok, ) = address(pool).call(
            abi.encodeCall(guards.freeze, (TRIGGER, EVIDENCE))
        );
        require(!ok, "a freeze started after the sunset");
    }

    function test_aCommittedSecretRaisesTheFreezeOnce() public {
        bytes32 c = commitment(2, TRIGGER, EVIDENCE);
        (bool ok, ) = address(pool).call(
            abi.encodeCall(
                guards.revealFreeze,
                (shareOne[2], shareTwo[2], secretProof(2), TRIGGER, EVIDENCE)
            )
        );
        require(!ok, "a reveal passed without a commitment");
        vm.prank(EOA);
        guards.commitFreeze(c);
        (ok, ) = address(pool).call(
            abi.encodeCall(
                guards.revealFreeze,
                (shareOne[2], shareTwo[2], secretProof(2), TRIGGER, EVIDENCE)
            )
        );
        require(!ok, "a reveal passed in its commitment's block");
        vm.roll(block.number + 1);
        vm.prank(address(0xD00D));
        guards.revealFreeze(
            shareOne[2],
            shareTwo[2],
            secretProof(2),
            TRIGGER,
            EVIDENCE
        );
        require(pool.paused(), "a revealed secret did not freeze");
        (ok, ) = address(pool).call(
            abi.encodeCall(
                guards.revealFreeze,
                (shareOne[2], shareTwo[2], secretProof(2), TRIGGER, EVIDENCE)
            )
        );
        require(!ok, "a spent secret passed again");
    }

    function test_aRefusedRevealStillSpendsItsSecret() public {
        _freeze();
        guards.commitFreeze(commitment(1, TRIGGER, EVIDENCE));
        vm.roll(block.number + 1);
        (uint64 until, , , ) = guards.freezeState();
        guards.revealFreeze(
            shareOne[1],
            shareTwo[1],
            secretProof(1),
            TRIGGER,
            EVIDENCE
        );
        (uint64 after_, , , ) = guards.freezeState();
        require(after_ == until, "a reveal during a freeze moved it");
        guards.unfreeze();
        (bool ok, ) = address(pool).call(
            abi.encodeCall(
                guards.revealFreeze,
                (shareOne[1], shareTwo[1], secretProof(1), TRIGGER, EVIDENCE)
            )
        );
        require(!ok, "a secret revealed while refused worked later");
    }

    /// @dev With a single-hashed leaf, the two children of an inner node would pass as shares under the shorter
    ///      proof; the double-hashed leaf refuses them.
    function test_anInnerNodeIsNoSecret() public {
        bytes32 a = leaves[0] < leaves[1] ? leaves[0] : leaves[1];
        bytes32 b = leaves[0] < leaves[1] ? leaves[1] : leaves[0];
        bytes32[] memory proof = new bytes32[](1);
        proof[0] = hashPair(leaves[2], leaves[3]);
        guards.commitFreeze(keccak256(abi.encode(a, b, TRIGGER, EVIDENCE)));
        vm.roll(block.number + 1);
        (bool ok, ) = address(pool).call(
            abi.encodeCall(
                guards.revealFreeze,
                (a, b, proof, TRIGGER, EVIDENCE)
            )
        );
        require(!ok, "an inner node's children passed as a secret");
        require(!pool.paused(), "an inner node froze the pool");
    }

    /// @dev One holder never carries a pause level and the freeze: a pause holder granted FREEZER_ROLE is refused.
    function test_aPauseHolderCannotFreeze() public {
        address[2] memory holders = [GUARDIAN, COUNCIL];
        for (uint256 i; i < holders.length; ++i) {
            pool.grantRole(FREEZER_ROLE, holders[i]);
            vm.prank(holders[i]);
            (bool ok, bytes memory err) = address(pool).call(
                abi.encodeCall(guards.freeze, (TRIGGER, EVIDENCE))
            );
            require(
                !ok &&
                    selectorOf(err) == ExitControls.FreezerHoldsPause.selector,
                "a pause holder froze the pool"
            );
        }
        require(!pool.paused(), "a refused freeze paused the pool");
        _freeze();
    }

    /// @dev Someone who copies a reveal can only raise the freeze its commitment bound: another trigger fails.
    function test_aRevealIsBoundToItsTriggerAndEvidence() public {
        guards.commitFreeze(commitment(3, TRIGGER, EVIDENCE));
        vm.roll(block.number + 1);
        (bool ok, ) = address(pool).call(
            abi.encodeCall(
                guards.revealFreeze,
                (
                    shareOne[3],
                    shareTwo[3],
                    secretProof(3),
                    keccak256("C2"),
                    EVIDENCE
                )
            )
        );
        require(!ok, "a reveal passed under another trigger");
    }
}

/// @dev A pool whose freeze power has no sunset yet: nothing can be frozen until governance sets one, at most a year
///      out.
contract FreezeSunsetTest is GuardsFixture {
    function freezePower() internal pure override returns (bool) {
        return false;
    }

    function test_noSunsetNoFreezeAndTheFirstIsAtMostAYearOut() public {
        vm.prank(SAFE);
        (bool ok, ) = address(pool).call(
            abi.encodeCall(guards.freeze, (keccak256("C1"), bytes32(0)))
        );
        require(!ok, "a freeze started with no sunset set");
        (ok, ) = address(pool).call(
            abi.encodeCall(
                guards.setFreezeSunset,
                (uint64(block.timestamp + 365 days + 1))
            )
        );
        require(!ok, "the first sunset was set more than a year out");
        vm.prank(EOA);
        (ok, ) = address(pool).call(
            abi.encodeCall(
                guards.setFreezeSunset,
                (uint64(block.timestamp + 1 days))
            )
        );
        require(!ok, "an outsider set the sunset");
        guards.setFreezeSunset(uint64(block.timestamp + 365 days));
        vm.prank(SAFE);
        guards.freeze(keccak256("C1"), bytes32(0));
        require(pool.paused(), "a freeze inside the power's life failed");
    }

    /// @dev Zero is the unset state, so once a sunset is set zero is refused: passing through it would let the next
    ///      call take the first-time bound again and move the sunset later, or revive the power after it ended.
    function test_aSetSunsetNeverReturnsToZeroOrMovesLater() public {
        (bool ok, ) = address(pool).call(
            abi.encodeCall(guards.setFreezeSunset, (uint64(0)))
        );
        require(!ok, "a zero sunset was accepted as the first");
        uint64 first = uint64(block.timestamp + 200 days);
        guards.setFreezeSunset(first);
        vm.warp(block.timestamp + 100 days);
        (ok, ) = address(pool).call(
            abi.encodeCall(guards.setFreezeSunset, (uint64(0)))
        );
        require(!ok, "a set sunset returned to zero");
        (ok, ) = address(pool).call(
            abi.encodeCall(
                guards.setFreezeSunset,
                (uint64(block.timestamp + 365 days))
            )
        );
        require(!ok, "a set sunset moved later");
        vm.warp(first);
        (ok, ) = address(pool).call(
            abi.encodeCall(guards.setFreezeSunset, (uint64(0)))
        );
        require(!ok, "an ended power was reset to zero");
        (ok, ) = address(pool).call(
            abi.encodeCall(
                guards.setFreezeSunset,
                (uint64(block.timestamp + 365 days))
            )
        );
        require(!ok, "an ended power was revived");
        vm.prank(SAFE);
        (ok, ) = address(pool).call(
            abi.encodeCall(guards.freeze, (keccak256("C1"), bytes32(0)))
        );
        require(!ok, "a freeze started after the sunset");
        (, , uint64 sunsetAt, ) = guards.freezeState();
        require(sunsetAt == first, "the sunset moved");
    }
}

/// @dev A queue that reports this pool but a delay past one closure episode, which ExitQueue's constructor refuses.
contract LongDelayQueue {
    address public immutable pool;
    uint256 public constant delay = 72 hours + 1;

    constructor(address pool_) {
        pool = pool_;
    }
}

/// @dev Governance binds only a queue of this pool whose delay is at most one closure episode.
contract QueueBindingTest is GuardsFixture {
    function test_aQueueAboveTheMaximumDelayIsRefused() public {
        address longQueue = address(new LongDelayQueue(address(pool)));
        (bool ok, bytes memory err) = address(pool).call(
            abi.encodeCall(guards.setExitQueue, (longQueue))
        );
        require(
            !ok && selectorOf(err) == DarkPool.ExitQueueNotBound.selector,
            "a queue above the maximum delay was bound"
        );
        address atMax = address(new ExitQueue(address(pool), 72 hours));
        guards.setExitQueue(atMax);
        require(
            guards.exitQueue() == atMax,
            "a queue at the maximum delay was refused"
        );
    }
}
