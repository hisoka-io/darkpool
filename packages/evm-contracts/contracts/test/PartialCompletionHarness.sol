// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

import {DarkPool} from "../DarkPool.sol";
import {MerkleTreeLib} from "../libraries/MerkleTreeLib.sol";
import {IAssetPolicy} from "../interfaces/IAssetPolicy.sol";
import {PartialNoteHash} from "./PartialNoteHash.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";

/**
 * @title PartialCompletionHarness
 * @notice Test-only pool that completes partial notes in the transaction that funds them. A completion turns a core
 *         into leaf = H_LEAF(core, asset_id, value): the pool supplies asset_id and measures value as its own balance
 *         change, then adds both into the ciphertext words that carry them (the stream cipher is additive), so the
 *         note it emits is the NewNote a proof-minted note of the same contents emits.
 * @dev Both entrypoints stand in for a spend whose proof binds the target, the call hash and, per core, the asset,
 *      the minimum value, eph_pub.x and the ciphertext with its asset and value words zero; no proof is checked here.
 *      The balance change is sound only because the whole window runs under the pool's reentrancy lock: no deposit,
 *      exit or settlement can move the pool's balance between the mark and the measurement. It inherits DarkPool's
 *      initializer and adds none.
 * @custom:oz-upgrades-unsafe-allow missing-initializer
 */
contract PartialCompletionHarness is DarkPool {
    using SafeERC20 for IERC20;
    using MerkleTreeLib for MerkleTreeLib.Tree;

    struct PartialOutput {
        bytes32 core;
        address asset;
        uint256 minValue;
        uint256 ephX;
        bytes32[7] ciphertext;
    }

    uint256 private constant FR =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;

    /// @dev Transient record per core: [asset or COMPLETED, minValue, ephX, ciphertext[0..6]]. An asset address is
    ///      never 1, so COMPLETED cannot alias a bound asset.
    uint256 private constant COMPLETED = 1;
    /// @dev keccak256("hisoka.partial.completer")
    uint256 private constant COMPLETER_SLOT =
        0x317bb92b4935e94759fe4de3008b8b0549bfb74648c0944770750723965d79ef;
    /// @dev keccak256("hisoka.partial.core")
    uint256 private constant CORE_SEED =
        0xa408fea9a9235b1202f499a5f5c86e65dfedfc1c778bd205549b5d3389668d33;
    /// @dev keccak256("hisoka.partial.mark")
    uint256 private constant MARK_SEED =
        0xabc834eaf67197f8eed4410173e67d216b863859b5ea0d47cbd6af60445344ef;

    error NotCompleter(address caller);
    error CoreAlreadyOpen(bytes32 core);
    error CoreNotOpen(bytes32 core);
    error CoreAlreadyCompleted(bytes32 core);
    error PartialNotCompleted(bytes32 core);
    error WrongAsset(bytes32 core, address bound, address given);
    error BelowMinimum(bytes32 core, uint256 value, uint256 minValue);
    error ChainIdTooLarge(uint256 chainId);

    /// @notice Pay `inValue` of `inAsset` to `target`, open one completion window per output, call `target`, and
    ///         require that `target` completed every output through `completePartial` before returning.
    function spendIntoAdaptor(
        address inAsset,
        uint256 inValue,
        address target,
        bytes calldata callData,
        PartialOutput[] calldata outputs
    ) external nonReentrant whenNotPaused checkpointAfter {
        _payTarget(inAsset, inValue, target);
        _tstore(COMPLETER_SLOT, uint256(uint160(target)));
        for (uint256 i; i < outputs.length; ++i) _open(outputs[i]);
        _callTarget(target, callData);
        for (uint256 i; i < outputs.length; ++i) {
            uint256 base = _coreBase(outputs[i].core);
            if (_tload(base) != COMPLETED)
                revert PartialNotCompleted(outputs[i].core);
            _tstore(base, 0);
            _tstore(_markSlot(outputs[i].asset), 0);
        }
        _tstore(COMPLETER_SLOT, 0);
    }

    /// @notice Complete an open core with the pool's balance change in `asset` since the window opened, or since the
    ///         last completion in that asset. Only the target of the running spend may call it, once per core.
    function completePartial(bytes32 core, address asset) external {
        if (msg.sender != address(uint160(_tload(COMPLETER_SLOT))))
            revert NotCompleter(msg.sender);
        uint256 base = _coreBase(core);
        uint256 bound = _tload(base);
        if (bound == 0) revert CoreNotOpen(core);
        if (bound == COMPLETED) revert CoreAlreadyCompleted(core);
        if (bound != uint256(uint160(asset)))
            revert WrongAsset(core, address(uint160(bound)), asset);
        _tstore(base, COMPLETED);

        bytes32[7] memory ct;
        for (uint256 j; j < 7; ++j) ct[j] = bytes32(_tload(base + 3 + j));
        _complete(core, asset, _tload(base + 1), _tload(base + 2), ct);
    }

    /// @notice The same spend with no callback: the pool completes every output itself after `target` returns.
    function spendIntoAdaptorSelfComplete(
        address inAsset,
        uint256 inValue,
        address target,
        bytes calldata callData,
        PartialOutput[] calldata outputs
    ) external nonReentrant whenNotPaused checkpointAfter {
        _payTarget(inAsset, inValue, target);
        for (uint256 i; i < outputs.length; ++i) {
            _requireCanonical(outputs[i]);
            _mark(outputs[i].asset);
        }
        _callTarget(target, callData);
        for (uint256 i; i < outputs.length; ++i) {
            PartialOutput calldata o = outputs[i];
            _complete(o.core, o.asset, o.minValue, o.ephX, o.ciphertext);
        }
        for (uint256 i; i < outputs.length; ++i)
            _tstore(_markSlot(outputs[i].asset), 0);
    }

    function _complete(
        bytes32 core,
        address asset,
        uint256 minValue,
        uint256 ephX,
        bytes32[7] memory ct
    ) private {
        uint256 markSlot = _markSlot(asset);
        uint256 balance = IERC20(asset).balanceOf(address(this));
        uint256 value = balance - _tload(markSlot);
        _tstore(markSlot, balance);
        if (value == 0) revert ValueZero();
        if (value >> 128 != 0) revert ValueTooLarge();
        if (value < minValue) revert BelowMinimum(core, value, minValue);

        address policy = _assetPolicyStorage().policy;
        if (policy != address(0)) IAssetPolicy(policy).checkEntry(asset, value);

        if (block.chainid >> 64 != 0) revert ChainIdTooLarge(block.chainid);
        uint256 assetId = uint256(uint160(asset)) | (block.chainid << 160);
        bytes32 leaf = bytes32(
            PartialNoteHash.leaf(uint256(core), assetId, value)
        );
        ct[0] = bytes32(addmod(uint256(ct[0]), assetId, FR));
        ct[1] = bytes32(addmod(uint256(ct[1]), value, FR));

        uint256 insertedAt = _treeStorage().tree.insert(leaf);
        emit NewNote(insertedAt, leaf, ephX, ct);
    }

    function _open(PartialOutput calldata o) private {
        _requireCanonical(o);
        uint256 base = _coreBase(o.core);
        if (_tload(base) != 0) revert CoreAlreadyOpen(o.core);
        _tstore(base, uint256(uint160(o.asset)));
        _tstore(base + 1, o.minValue);
        _tstore(base + 2, o.ephX);
        for (uint256 j; j < 7; ++j)
            _tstore(base + 3 + j, uint256(o.ciphertext[j]));
        _mark(o.asset);
    }

    function _mark(address asset) private {
        _tstore(_markSlot(asset), IERC20(asset).balanceOf(address(this)));
    }

    /// @dev The pool stores, hashes and emits these words, so each must be a field element, as the proof's are.
    function _requireCanonical(PartialOutput calldata o) private pure {
        if (uint256(o.core) >= FR || o.ephX >= FR) revert NonCanonicalField();
        for (uint256 j; j < 7; ++j) {
            if (uint256(o.ciphertext[j]) >= FR) revert NonCanonicalField();
        }
    }

    function _payTarget(address asset, uint256 value, address target) private {
        if (value != 0) IERC20(asset).safeTransfer(target, value);
    }

    function _callTarget(address target, bytes calldata callData) private {
        (bool ok, bytes memory ret) = target.call(callData);
        if (!ok) {
            assembly ("memory-safe") {
                revert(add(ret, 0x20), mload(ret))
            }
        }
    }

    function _coreBase(bytes32 core) private pure returns (uint256 slot) {
        assembly ("memory-safe") {
            mstore(0x00, core)
            mstore(0x20, CORE_SEED)
            slot := keccak256(0x00, 0x40)
        }
    }

    function _markSlot(address asset) private pure returns (uint256 slot) {
        assembly ("memory-safe") {
            mstore(0x00, asset)
            mstore(0x20, MARK_SEED)
            slot := keccak256(0x00, 0x40)
        }
    }

    function _tload(uint256 slot) private view returns (uint256 v) {
        assembly ("memory-safe") {
            v := tload(slot)
        }
    }

    function _tstore(uint256 slot, uint256 v) private {
        assembly ("memory-safe") {
            tstore(slot, v)
        }
    }
}
