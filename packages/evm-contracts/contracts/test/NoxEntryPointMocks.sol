// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";

contract MockNoxPaymentAdapter {
    using SafeERC20 for IERC20;

    address public immutable ENTRY_POINT;
    address public immutable FEE_ASSET;
    uint256 public shortfall;

    error NotEntryPoint();

    constructor(address entryPoint, address feeAsset) {
        ENTRY_POINT = entryPoint;
        FEE_ASSET = feeAsset;
    }

    function setShortfall(uint256 amount) external {
        shortfall = amount;
    }

    function pay(
        bytes32,
        bytes32,
        address feeAsset,
        uint256 amount,
        bytes calldata
    ) external {
        if (msg.sender != ENTRY_POINT) revert NotEntryPoint();
        if (feeAsset != FEE_ASSET) revert NotEntryPoint();
        IERC20(feeAsset).safeTransfer(msg.sender, amount - shortfall);
    }
}

contract NoxActionTarget {
    uint256 public value;

    function setValue(uint256 nextValue) external returns (uint256) {
        value = nextValue;
        return nextValue;
    }

    function fail(string calldata reason) external pure {
        revert(reason);
    }
}

// Test-only: an exit that is a contract. It relays its own `execute` call and signs through ERC-1271, approving a
// quote id when the signature is keccak256("exit approves" || id). As the delegate of an EIP-7702 exit, it shows
// that the entry point keeps such an exit on ECDSA and never asks its code.
contract ContractExit {
    function relay(address target, bytes calldata data) external {
        (bool ok, bytes memory reason) = target.call(data);
        if (!ok) {
            assembly {
                revert(add(reason, 0x20), mload(reason))
            }
        }
    }

    function isValidSignature(
        bytes32 hash,
        bytes calldata signature
    ) external pure returns (bytes4) {
        if (
            signature.length == 32 &&
            bytes32(signature) ==
            keccak256(abi.encodePacked("exit approves", hash))
        ) return this.isValidSignature.selector;
        return 0xffffffff;
    }
}
