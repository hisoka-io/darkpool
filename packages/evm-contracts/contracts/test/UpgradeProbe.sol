// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

import {IAdaptor} from "../interfaces/IAdaptor.sol";

/// @dev Runs sequences of calls against a live pool inside one eth_call and undoes each, so two implementations answer
///      from the same state. Never deployed: scripts/hash-rules.ts places its code with a state override. As an adaptor
///      it makes the one call its spend's data names, which is how a completion gets its tokens.
contract UpgradeProbe is IAdaptor {
    struct Step {
        address target;
        bytes data;
    }

    /// @dev One answer per step that ran. When `completed` is false the last one is the revert data of the step that
    ///      stopped the sequence.
    struct Outcome {
        bool completed;
        bytes[] answers;
    }

    error SequenceNotUndone(uint256 index);

    function run(
        Step[][] calldata sequences
    ) external returns (Outcome[] memory outcomes) {
        outcomes = new Outcome[](sequences.length);
        for (uint256 i; i < sequences.length; ++i) {
            try this.attempt(sequences[i]) {
                revert SequenceNotUndone(i);
            } catch (bytes memory outcome) {
                outcomes[i] = abi.decode(outcome, (Outcome));
            }
        }
    }

    /// @dev Always reverts, with the outcome as its revert data.
    function attempt(Step[] calldata steps) external {
        bytes[] memory answers = new bytes[](steps.length);
        uint256 ran;
        bool ok = true;
        while (ok && ran < steps.length) {
            (ok, answers[ran]) = steps[ran].target.call(steps[ran].data);
            ++ran;
        }
        bytes memory outcome;
        assembly ("memory-safe") {
            mstore(answers, ran)
        }
        outcome = abi.encode(Outcome(ok, answers));
        assembly ("memory-safe") {
            revert(add(outcome, 0x20), mload(outcome))
        }
    }

    function onAdaptorSpend(
        address,
        uint256,
        bytes calldata data
    ) external returns (bytes4) {
        (address target, bytes memory call) = abi.decode(
            data,
            (address, bytes)
        );
        (bool ok, bytes memory reason) = target.call(call);
        if (!ok) {
            assembly ("memory-safe") {
                revert(add(reason, 0x20), mload(reason))
            }
        }
        return IAdaptor.onAdaptorSpend.selector;
    }
}
