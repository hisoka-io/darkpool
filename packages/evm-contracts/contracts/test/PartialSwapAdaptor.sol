// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {PartialCompletionHarness} from "./PartialCompletionHarness.sol";
import {PartialNoteHash} from "./PartialNoteHash.sol";

/// @dev Test-only adaptor driven by a script of steps, so a test can play an honest swap or a faulty one.
contract PartialSwapAdaptor {
    using SafeERC20 for IERC20;

    uint8 public constant PAY = 0;
    uint8 public constant COMPLETE = 1;
    uint8 public constant CALL = 2;

    /// @dev PAY sends `amount` of `token` to the pool; COMPLETE completes `core` in `token`; CALL approves the pool
    ///      for `amount` of `token` when non-zero, then calls `target` with `data`.
    struct Step {
        uint8 op;
        address token;
        uint256 amount;
        bytes32 core;
        address target;
        bytes data;
    }

    error UnknownStep(uint8 op);

    PartialCompletionHarness public immutable pool;

    constructor(PartialCompletionHarness pool_) {
        pool = pool_;
    }

    function run(Step[] calldata steps) external {
        for (uint256 i; i < steps.length; ++i) {
            Step calldata s = steps[i];
            if (s.op == PAY) {
                IERC20(s.token).safeTransfer(address(pool), s.amount);
            } else if (s.op == COMPLETE) {
                pool.completePartial(s.core, s.token);
            } else if (s.op == CALL) {
                if (s.amount != 0)
                    IERC20(s.token).forceApprove(address(pool), s.amount);
                (bool ok, bytes memory ret) = s.target.call(s.data);
                if (!ok) {
                    assembly ("memory-safe") {
                        revert(add(ret, 0x20), mload(ret))
                    }
                }
            } else {
                revert UnknownStep(s.op);
            }
        }
    }
}

/// @dev Test-only: runs calls back to back in one transaction, to show no window state outlives its action.
contract PartialActionBundle {
    function runAll(
        address[] calldata targets,
        bytes[] calldata calls
    ) external {
        for (uint256 i; i < calls.length; ++i) {
            (bool ok, bytes memory ret) = targets[i].call(calls[i]);
            if (!ok) {
                assembly ("memory-safe") {
                    revert(add(ret, 0x20), mload(ret))
                }
            }
        }
    }
}

/// @dev Test-only: the gas of one linked leaf hash, cold then warm, inside one call.
contract PartialNoteHashProbe {
    event HashGas(uint256 cold, uint256 warm);

    function measure(uint256 core, uint256 assetId, uint256 value) external {
        uint256 g0 = gasleft();
        PartialNoteHash.leaf(core, assetId, value);
        uint256 g1 = gasleft();
        PartialNoteHash.leaf(core, assetId, value + 1);
        uint256 g2 = gasleft();
        emit HashGas(g0 - g1, g1 - g2);
    }
}
