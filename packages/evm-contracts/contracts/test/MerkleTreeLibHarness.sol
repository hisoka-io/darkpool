// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

import "../libraries/MerkleTreeLib.sol";
import {Poseidon2} from "../Poseidon/Poseidon2.sol";
import {Field} from "../Poseidon/Field.sol";

/// @dev Test-only per-insert walk that runs every level unconditionally and saves a root on every insert, the
/// way the pool did before checkpoint roots (a root marked known with no time): the differential reference for
/// MerkleTreeLib. Shares MerkleTreeLib.Tree so the frontiers are slot-for-slot comparable at the live levels.
library FullWalkMerkleTree {
    using Field for uint256;

    function insert(
        MerkleTreeLib.Tree storage self,
        bytes32 _leaf
    ) internal returns (uint256) {
        if (_leaf == bytes32(0)) revert MerkleTreeLib.InvalidLeaf();
        uint256 depth = self.TREE_DEPTH;
        uint256 leafIndex = self.nextLeafIndex;
        if (leafIndex >= (1 << depth)) revert MerkleTreeLib.TreeIsFull();

        bytes32 node = _leaf;
        uint256 index = leafIndex;

        for (uint256 level = 0; level < depth; ) {
            if (index & 1 == 0) {
                self.sideNodes[level] = node;
            } else {
                node = bytes32(
                    Field.Type.unwrap(
                        Poseidon2.hash_3(
                            uint256(self.sideNodes[level]).toField(),
                            uint256(node).toField(),
                            level.toField()
                        )
                    )
                );
            }
            unchecked {
                index >>= 1;
                ++level;
            }
        }

        unchecked {
            self.nextLeafIndex = leafIndex + 1;
        }
        self.rootStamps[node] = MerkleTreeLib.STAMP_KNOWN;
        self.latestRoot = node;
        return leafIndex;
    }
}

/// @dev Test-only MUTANT: skips the frontier write at the first index==0 level, so it diverges at every
/// power-of-two crossing. Proves the boundary suite fails when that write is dropped; depend on nothing here.
library BreakBeforeWriteMerkleTree {
    using Field for uint256;

    function insert(
        MerkleTreeLib.Tree storage self,
        bytes32 _leaf
    ) internal returns (uint256) {
        if (_leaf == bytes32(0)) revert MerkleTreeLib.InvalidLeaf();
        uint256 depth = self.TREE_DEPTH;
        uint256 leafIndex = self.nextLeafIndex;
        if (leafIndex >= (1 << depth)) revert MerkleTreeLib.TreeIsFull();

        bytes32 node = _leaf;
        uint256 index = leafIndex;

        for (uint256 level = 0; level < depth; ) {
            if (index == 0) break;
            if (index & 1 == 0) {
                self.sideNodes[level] = node;
            } else {
                node = bytes32(
                    Field.Type.unwrap(
                        Poseidon2.hash_3(
                            uint256(self.sideNodes[level]).toField(),
                            uint256(node).toField(),
                            level.toField()
                        )
                    )
                );
            }
            unchecked {
                index >>= 1;
                ++level;
            }
        }

        unchecked {
            self.nextLeafIndex = leafIndex + 1;
        }
        self.rootStamps[node] = MerkleTreeLib.STAMP_KNOWN;
        self.latestRoot = node;
        return leafIndex;
    }
}

abstract contract MerkleTreeHarnessBase {
    using MerkleTreeLib for MerkleTreeLib.Tree;

    MerkleTreeLib.Tree internal tree;
    bytes32[] internal rootHistory;

    function _doInsert(bytes32 leaf) internal virtual;

    function insert(bytes32 leaf) public {
        _doInsert(leaf);
    }

    function insertMany(bytes32[] calldata leaves) public {
        for (uint256 i = 0; i < leaves.length; ++i) {
            _doInsert(leaves[i]);
            rootHistory.push(tree.latestRoot);
        }
    }

    function sideNode(uint256 level) public view returns (bytes32) {
        return tree.sideNodes[level];
    }

    /// @dev Fakes the storage shape of a tree holding `leafIndex` leaves so mature-tree gas is exact. The
    ///      injected nodes are not real subtree roots: only ever compare two walks over the SAME warped state.
    function warpTo(uint256 leafIndex, uint256 filledLevels) public {
        tree.nextLeafIndex = leafIndex;
        for (uint256 level = 0; level < filledLevels; ++level) {
            // Must be non-zero and in-field: the walk feeds a frontier node straight into Poseidon2.
            uint256 v = (uint256(keccak256(abi.encode("warp", level))) %
                (Field.PRIME - 1)) + 1;
            tree.sideNodes[level] = bytes32(v);
        }
    }

    function getRootHistory() public view returns (bytes32[] memory) {
        return rootHistory;
    }

    function getCurrentRoot() public view returns (bytes32) {
        return tree.getCurrentRoot();
    }

    function getNextLeafIndex() public view returns (uint256) {
        return tree.nextLeafIndex;
    }

    function isKnownRoot(bytes32 root) public view returns (bool) {
        return tree.isKnown(root);
    }
}

/// @dev `insert` checkpoints after every leaf, so its root history is the per-insert history the references
///      produce; `insertLazy` and `checkpoint` drive the frontier and the checkpoint separately.
contract MerkleTreeLibHarness is MerkleTreeHarnessBase {
    using MerkleTreeLib for MerkleTreeLib.Tree;

    uint256 internal constant ROOT_EPOCH = 1 hours;

    MerkleTreeLib.Checkpoint internal cp;

    constructor(uint32 depth) {
        tree.init(depth);
    }

    function _doInsert(bytes32 leaf) internal override {
        tree.insert(leaf);
        tree.checkpoint(cp, ROOT_EPOCH);
    }

    function insertLazy(bytes32 leaf) public {
        tree.insert(leaf);
    }

    function checkpoint() public returns (bool saved) {
        return tree.checkpoint(cp, ROOT_EPOCH);
    }

    function computeRoot() public view returns (bytes32) {
        return tree.computeRoot();
    }

    function checkpointedCount() public view returns (uint256) {
        return cp.leafCount;
    }

    function rootStamp(
        bytes32 root
    ) public view returns (uint64 savedAt, bool epochAnchor) {
        return tree.rootStamp(root);
    }
}

contract FullWalkMerkleTreeHarness is MerkleTreeHarnessBase {
    using FullWalkMerkleTree for MerkleTreeLib.Tree;
    using MerkleTreeLib for MerkleTreeLib.Tree;

    constructor(uint32 depth) {
        tree.init(depth);
    }

    function _doInsert(bytes32 leaf) internal override {
        FullWalkMerkleTree.insert(tree, leaf);
    }
}

contract BreakBeforeWriteMerkleTreeHarness is MerkleTreeHarnessBase {
    using BreakBeforeWriteMerkleTree for MerkleTreeLib.Tree;
    using MerkleTreeLib for MerkleTreeLib.Tree;

    constructor(uint32 depth) {
        tree.init(depth);
    }

    function _doInsert(bytes32 leaf) internal override {
        BreakBeforeWriteMerkleTree.insert(tree, leaf);
    }
}
