// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

import {DarkPool} from "../../contracts/DarkPool.sol";
import {IDarkPool} from "../../contracts/interfaces/IDarkPool.sol";
import {VerifierRegistry} from "../../contracts/governance/VerifierRegistry.sol";
import {SecondProofTestVerifier} from "../../contracts/test/SecondProofTestVerifier.sol";
import {AcceptingRecipient} from "../../contracts/test/FeePairingTestContracts.sol";
import {CIRCUIT_DUAL_PROOF, CIRCUIT_WITHDRAW} from "../../contracts/libraries/CircuitIds.sol";
import {NoteLib} from "../../contracts/libraries/NoteLib.sol";
import {StubStatements} from "./StubStatements.sol";
import {GuardsFixture} from "./GuardsFixture.sol";

/**
 * @dev The second-proof gate with a test-only second verifier: it meters the window's cumulative outflow (only a
 *      payout past the instant budget, which books, needs a second proof), each record pays one booking, a council
 *      suspension holds only booked outflow and ends with the episode, only the governor removes it, and a payout no
 *      proof stands behind (an escrow refund) never needs one.
 */
contract SecondProofGateTest is GuardsFixture {
    SecondProofTestVerifier internal second;

    function setUp() public override {
        super.setUp();
        deposit(20_000e18);
        vm.warp(block.timestamp + 1 days);
        second = activateSecondVerifier(keccak256("key one"));
        require(
            pool.verifier(CIRCUIT_DUAL_PROOF) == address(second),
            "the second verifier is not in the pool's slot"
        );
    }

    function _word(bytes32[] memory pi) internal view returns (bytes32) {
        return guards.secondProofWord(CIRCUIT_WITHDRAW, pi);
    }

    function _record(bytes32[] memory pi) internal {
        bytes32 word = _word(pi);
        guards.recordSecondProof(word, second.proofFor(word));
    }

    function test_outflowInsideTheInstantBudgetNeedsNoSecondProof() public {
        require(
            withdrawErr(EOA, 600e18).length == 0 &&
                withdrawErr(EOA, 400e18).length == 0,
            "an exit inside the instant budget was gated"
        );
        bytes32[] memory pi = withdrawStatement(EOA, 1);
        require(
            selectorOf(tryWithdraw(pi)) ==
                DarkPool.SecondProofRequired.selector,
            "a payout past the window's instant budget passed the gate"
        );
    }

    function test_aBookedExitConsumesItsSecondProofOnce() public {
        bytes32[] memory pi = withdrawStatement(EOA, 1_500e18);
        bytes memory err = tryWithdraw(pi);
        require(
            selectorOf(err) == DarkPool.SecondProofRequired.selector,
            "a booked exit passed without a second proof"
        );
        bytes32 word = _word(pi);
        (bool ok, ) = address(pool).call(
            abi.encodeCall(
                guards.recordSecondProof,
                (word, second.proofFor(bytes32(uint256(word) ^ 1)))
            )
        );
        require(!ok, "a wrong second proof was recorded");
        _record(pi);
        require(
            guards.secondProof(word) == address(second),
            "the record names another verifier"
        );
        uint256 count = queue.payoutCount();
        require(tryWithdraw(pi).length == 0, "the proven exit was refused");
        require(
            queue.payoutCount() == count + 1,
            "the proven exit did not book"
        );
        require(
            guards.secondProof(word) == address(0),
            "the record survived its payout"
        );
        bytes32[] memory other = withdrawStatement(EOA, 1_500e18);
        require(
            selectorOf(tryWithdraw(other)) ==
                DarkPool.SecondProofRequired.selector,
            "one record paid a second exit"
        );
    }

    function test_aContractRecipientNeverReachesTheGate() public {
        address router = address(new AcceptingRecipient());
        require(
            withdrawErr(router, 900e18).length == 0,
            "an instant exit to a contract was refused"
        );
        require(
            selectorOf(withdrawErr(router, 200e18)) ==
                DarkPool.InstantOutflowSpent.selector,
            "a contract recipient past the instant budget reached the gate"
        );
    }

    function test_aContractPaidWithoutACallBooksOnlyWithASecondProof() public {
        address account = address(new AcceptingRecipient());
        bytes32 noCall = NoteLib.INTENT_NO_CALL;
        bytes32[] memory pi = withdrawStatement(account, 1_500e18, noCall);
        require(
            selectorOf(tryWithdraw(pi, noCall)) ==
                DarkPool.SecondProofRequired.selector,
            "a booked payout to a contract passed without a second proof"
        );
        _record(pi);
        uint256 count = queue.payoutCount();
        require(
            tryWithdraw(pi, noCall).length == 0 &&
                queue.payoutCount() == count + 1,
            "the proven payout to a contract did not book"
        );
    }

    function test_aSuspensionHoldsOnlyBookedOutflowAndEndsWithTheEpisode()
        public
    {
        bytes32[] memory pi = withdrawStatement(EOA, 1_500e18);
        _record(pi);
        vm.prank(COUNCIL);
        registry.suspend(address(second));
        (, , , , , uint256 closureEndsAt, ) = guards.exitState();
        require(
            withdrawErr(EOA, 500e18).length == 0,
            "a suspended second verifier held instant outflow"
        );
        require(
            selectorOf(tryWithdraw(pi)) ==
                DarkPool.SecondProofSuspended.selector,
            "a booked exit passed while the second verifier was suspended"
        );
        bytes32[] memory next = withdrawStatement(EOA, 1_200e18);
        bytes32 word = _word(next);
        (bool ok, ) = address(pool).call(
            abi.encodeCall(
                guards.recordSecondProof,
                (word, second.proofFor(word))
            )
        );
        require(!ok, "a suspended second verifier recorded a proof");
        vm.warp(closureEndsAt);
        bytes32[] memory late = withdrawStatement(EOA, 1_500e18);
        _record(late);
        require(
            tryWithdraw(late).length == 0,
            "the gate stayed suspended past the episode"
        );
    }

    function test_onlyTheGovernorRemovesTheSecondVerifier() public {
        vm.prank(GUARDIAN);
        (bool ok, ) = address(registry).call(
            abi.encodeCall(VerifierRegistry.remove, (address(second)))
        );
        require(!ok, "the guardian removed the second verifier");
        vm.prank(governor);
        registry.remove(address(second));
        require(
            pool.verifier(CIRCUIT_DUAL_PROOF) == address(0),
            "a removal left a verifier in the gate's slot"
        );
        require(
            withdrawErr(EOA, 1_500e18).length == 0,
            "a removed second verifier still held a booked exit"
        );
    }

    /// @dev A removal during the council's suspension ends it in the registry too, so no one can later lift it and
    ///      have the pool read the empty slot's zero write as a fresh suspension that opens an episode.
    function test_aRemovalEndsTheSuspensionSoNoLiftOpensAnEpisode() public {
        vm.prank(COUNCIL);
        registry.suspend(address(second));
        vm.prank(governor);
        registry.remove(address(second));
        require(
            registry.suspendedUntil(CIRCUIT_DUAL_PROOF) == 0,
            "the removal left the suspension recorded"
        );
        (, uint256 nextHardPauseAt, , , , uint256 closureEndsAt, ) = guards
            .exitState();
        require(
            closureEndsAt == block.timestamp,
            "the removal did not end the episode it emptied"
        );
        vm.warp(nextHardPauseAt);
        vm.prank(EOA);
        (bool ok, ) = address(registry).call(
            abi.encodeCall(
                VerifierRegistry.liftSuspension,
                (CIRCUIT_DUAL_PROOF)
            )
        );
        require(!ok, "a stranger lifted a removed verifier's suspension");
        (, , , , , uint256 endsAfter, ) = guards.exitState();
        require(endsAfter == closureEndsAt, "a stranger opened an episode");
        vm.prank(COUNCIL);
        pool.hardPause();
    }

    /// @dev After the kernel freeze, switching the gate off needs the same public announcement as switching it on.
    function test_removingTheLiveSecondVerifierAfterTheKernelFreezeNeedsItsAnnouncement()
        public
    {
        vm.warp(block.timestamp + 731 days);
        pool.freezeKernel();
        bytes memory call = abi.encodeCall(
            VerifierRegistry.remove,
            (address(second))
        );
        vm.prank(governor);
        (bool ok, bytes memory err) = address(registry).call(call);
        require(
            !ok &&
                bytes4(err) == VerifierRegistry.AdditionNotAnnounced.selector,
            "the gate was switched off unannounced after the kernel freeze"
        );
        vm.prank(governor);
        registry.announce(keccak256(call));
        vm.warp(block.timestamp + registry.POST_FREEZE_MIN_DELAY() - 1);
        vm.prank(governor);
        (ok, ) = address(registry).call(call);
        require(!ok, "the gate was switched off before its announced delay");
        vm.warp(block.timestamp + 1);
        vm.prank(governor);
        registry.remove(address(second));
        require(
            pool.verifier(CIRCUIT_DUAL_PROOF) == address(0),
            "an announced removal left the gate on"
        );
    }

    function test_aReplacementVoidsTheOldVerifiersRecords() public {
        bytes32[] memory pi = withdrawStatement(EOA, 1_500e18);
        _record(pi);
        SecondProofTestVerifier next = activateSecondVerifier(
            keccak256("key two")
        );
        require(
            selectorOf(tryWithdraw(pi)) ==
                DarkPool.SecondProofRequired.selector,
            "a record by a replaced verifier paid"
        );
        bytes32 word = _word(pi);
        guards.recordSecondProof(word, next.proofFor(word));
        require(tryWithdraw(pi).length == 0, "the new record did not pay");
    }

    function test_anEscrowRefundPassesTheGateWithoutAProof() public {
        uint256 value = 1_500e18;
        token.mint(address(this), value);
        token.approve(address(pool), value);
        IDarkPool.PostingTerms memory t = IDarkPool.PostingTerms({
            core: uint256(fresh()),
            assetId: uint256(StubStatements.assetId(address(token))),
            minValue: 1,
            refundTo: EOA,
            expiry: uint64(block.timestamp + 1 hours)
        });
        pool.payPosting(t, value);
        withdrawErr(EOA, 900e18);
        vm.warp(block.timestamp + 1 hours + 144 hours);
        withdrawErr(EOA, 1_000e18);
        uint256 count = queue.payoutCount();
        pool.refundPosting(t, value);
        require(
            queue.payoutCount() == count + 1,
            "the refund did not book past the instant budget"
        );
    }
}
