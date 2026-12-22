// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

import {Poseidon2} from "../Poseidon/Poseidon2.sol";
import {Field} from "../Poseidon/Field.sol";

/**
 * @title MerkleTreeLib
 * @notice Append-only Lean Incremental Merkle Tree (Poseidon2) storing only the O(depth) frontier. An insert
 * updates the frontier and computes no root; `checkpoint` folds the frontier into the root of the tree at its
 * current leaf count and records it. Every checkpoint root is byte-identical to the full-tree lean IMT root at
 * that count, so it is also a root the per-insert tree would have produced. Operates on storage structs owned
 * by the calling contract.
 */
library MerkleTreeLib {
    using Field for uint256;

    error TreeIsFull();
    error InvalidDepth();
    error AlreadyInitialized();
    error InvalidLeaf();
    /// @dev The leaves still free are kept for the actions that let funds leave.
    error TreeReservedForExits();

    /// @notice The root over the first `leafCount` leaves is now spendable against.
    event CheckpointSaved(bytes32 indexed root, uint256 leafCount);

    /// @dev A root stamp packs bit 0 = known, bit 1 = first root saved in its epoch, bits 2..65 = the uint64
    ///      block time it was saved at. Every saved root carries its time; a rule that reads root time still refuses
    ///      0, which only an unknown root gives.
    uint256 internal constant STAMP_KNOWN = 1;
    uint256 internal constant STAMP_EPOCH_ANCHOR = 2;
    uint256 internal constant STAMP_TIME_SHIFT = 2;

    /// @dev The last leaves of the tree, 2^24 of 2^32: every withdraw inserts its change note, so a tree that entries
    ///      and transfers could fill would shut the exits.
    uint256 internal constant EXIT_RESERVE = 1 << 24;

    /// @dev `sideNodes[b]`, for every set bit b of `nextLeafIndex`, is the root of the complete height-b subtree
    ///      left of every later leaf; other slots are scratch. Every saved root is retained forever in
    ///      `rootStamps` (never cleared); the nullifier set, not root recency, is the double-spend guard, so a
    ///      proof against any historical root stays valid.
    struct Tree {
        uint256 TREE_DEPTH;
        mapping(uint256 => bytes32) sideNodes;
        uint256 nextLeafIndex;
        bytes32 latestRoot;
        mapping(bytes32 => uint256) rootStamps;
    }

    /// @dev The leaf count `latestRoot` covers and the block time it was saved at.
    struct Checkpoint {
        uint64 leafCount;
        uint64 savedAt;
    }

    function init(Tree storage self, uint32 _depth) internal {
        if (self.TREE_DEPTH != 0) revert AlreadyInitialized();
        if (_depth == 0 || _depth > 32) revert InvalidDepth();
        self.TREE_DEPTH = _depth;
    }

    /// @notice Append a leaf: fold it into the left siblings it completes and write one frontier slot.
    function insert(
        Tree storage self,
        bytes32 _leaf
    ) internal returns (uint256 leafIndex) {
        if (_leaf == bytes32(0)) revert InvalidLeaf();
        leafIndex = self.nextLeafIndex;
        if (leafIndex >= (1 << self.TREE_DEPTH)) revert TreeIsFull();

        bytes32 node = _leaf;
        uint256 index = leafIndex;
        uint256 level;
        // index < 2^depth bounds the climb by depth (<= 32), so the counters cannot overflow.
        while (index & 1 == 1) {
            node = _hash(self.sideNodes[level], node, level);
            unchecked {
                index >>= 1;
                ++level;
            }
        }
        self.sideNodes[level] = node;
        unchecked {
            self.nextLeafIndex = leafIndex + 1;
        }
    }

    /// @notice Refuses once at most EXIT_RESERVE leaves are free.
    function requireEntryRoom(Tree storage self) internal view {
        if (self.nextLeafIndex + EXIT_RESERVE >= (1 << self.TREE_DEPTH))
            revert TreeReservedForExits();
    }

    /// @notice Root of the first `nextLeafIndex` leaves, folded from the frontier at the set bits of the count.
    function computeRoot(
        Tree storage self
    ) internal view returns (bytes32 node) {
        uint256 n = self.nextLeafIndex;
        if (n == 0) return bytes32(0);
        uint256 level;
        while ((n >> level) & 1 == 0) {
            unchecked {
                ++level;
            }
        }
        node = self.sideNodes[level];
        uint256 rest = n >> (level + 1);
        unchecked {
            ++level;
        }
        // A clear bit means an empty right subtree: the lean IMT carries the node up unhashed.
        while (rest != 0) {
            if (rest & 1 == 1) node = _hash(self.sideNodes[level], node, level);
            unchecked {
                rest >>= 1;
                ++level;
            }
        }
    }

    /// @notice Count-or-time trigger: at least `maxPending` leaves pending, or a leaf pending and `maxAge`
    ///         seconds since the last checkpoint.
    function isDue(
        Tree storage self,
        Checkpoint storage cp,
        uint256 maxPending,
        uint256 maxAge
    ) internal view returns (bool) {
        uint256 pending = self.nextLeafIndex - cp.leafCount;
        return
            pending != 0 &&
            (pending >= maxPending ||
                block.timestamp >= uint256(cp.savedAt) + maxAge);
    }

    /// @notice Save the root over every leaf so far. A no-op (no root, no event, no revert) when nothing is
    ///         pending, so a front-run or duplicate call never fails a bundle that appends it.
    function checkpoint(
        Tree storage self,
        Checkpoint storage cp,
        uint256 epochLength
    ) internal returns (bool saved) {
        uint256 n = self.nextLeafIndex;
        if (n == cp.leafCount) return false;
        bytes32 root = computeRoot(self);
        uint256 last = cp.savedAt;
        bool anchor = last == 0 ||
            block.timestamp / epochLength != last / epochLength;
        self.rootStamps[root] = stampOf(block.timestamp, anchor);
        self.latestRoot = root;
        cp.leafCount = uint64(n);
        cp.savedAt = uint64(block.timestamp);
        emit CheckpointSaved(root, n);
        return true;
    }

    function stampOf(
        uint256 savedAt,
        bool epochAnchor
    ) internal pure returns (uint256) {
        return
            (uint256(uint64(savedAt)) << STAMP_TIME_SHIFT) |
            (epochAnchor ? STAMP_EPOCH_ANCHOR : 0) |
            STAMP_KNOWN;
    }

    function isKnown(
        Tree storage self,
        bytes32 _root
    ) internal view returns (bool) {
        return self.rootStamps[_root] != 0;
    }

    /// @return savedAt Block time the root was saved at; 0 for an unknown root.
    /// @return epochAnchor True when the root was the first saved in its epoch.
    function rootStamp(
        Tree storage self,
        bytes32 _root
    ) internal view returns (uint64 savedAt, bool epochAnchor) {
        uint256 s = self.rootStamps[_root];
        savedAt = uint64(s >> STAMP_TIME_SHIFT);
        epochAnchor = s & STAMP_EPOCH_ANCHOR != 0;
    }

    function getCurrentRoot(Tree storage self) internal view returns (bytes32) {
        return self.latestRoot;
    }

    /// @dev The level is absorbed so a sibling cannot be relocated between levels; see the matching binding in
    ///      `LeanRoot` in tree.circom and `LeanIMT.ts`.
    function _hash(
        bytes32 left,
        bytes32 right,
        uint256 level
    ) private pure returns (bytes32) {
        return
            bytes32(
                Field.Type.unwrap(
                    Poseidon2.hash_3(
                        uint256(left).toField(),
                        uint256(right).toField(),
                        level.toField()
                    )
                )
            );
    }
}
