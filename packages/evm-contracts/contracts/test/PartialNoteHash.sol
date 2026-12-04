// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

import {LibPoseidon2Yul} from "../Poseidon/LibPoseidon2Yul.sol";

/**
 * @title PartialNoteHash
 * @notice Two-level note commitment: core = H_CORE(version, note_type, conditions_hash, owner, psi, parents,
 *         c_mint_x) and leaf = H_LEAF(core, asset_id, value). Poseidon2 (eprint 2023/323, t = 4, rate 3) with
 *         IV = len * 2^64 + tag in the capacity word, after the SAFE sponge API (eprint 2023/522). The Merkle node
 *         hash keeps tag 0, so a leaf and a node over the same three words never share an IV.
 * @dev Tags are the top 8 bytes of keccak256(label). MUST match test/helpers/partialNote.ts.
 */
library PartialNoteHash {
    uint256 internal constant FR =
        0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001;

    /// @dev keccak256("hisoka.note.core") >> 192
    uint256 internal constant TAG_CORE = 0x6132a3591f81f70f;
    /// @dev keccak256("hisoka.note.leaf") >> 192
    uint256 internal constant TAG_LEAF = 0x84b95c0b419a82db;

    error NonCanonicalWord(uint256 word);

    /// @notice One permutation over [core, asset_id, value, 3 * 2^64 + TAG_LEAF].
    function leaf(
        uint256 coreHash,
        uint256 assetId,
        uint256 value
    ) public pure returns (uint256 out) {
        _requireCanonical(coreHash);
        _requireCanonical(assetId);
        _requireCanonical(value);
        (out, , , ) = LibPoseidon2Yul.permutation(
            coreHash,
            assetId,
            value,
            (3 << 64) + TAG_LEAF
        );
    }

    /// @notice Three permutations over the seven core fields, absorbed three at a time.
    function core(uint256[7] calldata f) public pure returns (uint256) {
        for (uint256 i; i < 7; ++i) _requireCanonical(f[i]);
        (uint256 s0, uint256 s1, uint256 s2, uint256 s3) = LibPoseidon2Yul
            .permutation(f[0], f[1], f[2], (7 << 64) + TAG_CORE);
        (s0, s1, s2, s3) = LibPoseidon2Yul.permutation(
            s0 + f[3],
            s1 + f[4],
            s2 + f[5],
            s3
        );
        (s0, , , ) = LibPoseidon2Yul.permutation(s0 + f[6], s1, s2, s3);
        return s0;
    }

    function _requireCanonical(uint256 word) private pure {
        if (word >= FR) revert NonCanonicalWord(word);
    }
}
