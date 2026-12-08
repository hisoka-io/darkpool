// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

/**
 * @title GroupBoard
 * @notice Public, append-only board for group creations. A creation carries the group's FROST key, the commitment to
 *         its random secret, the group's nullifier and viewing points, the GJKR transcript digest, one sealed copy of
 *         the secret per member and the group key's Schnorr signature over all of it. The board holds no state and
 *         no funds and sits outside every spend path; it checks only shape and field range. Each member checks the
 *         signature and its own copy off chain before using a group, so a post nobody signed is ignored, never
 *         trusted. The chain shows each group's member count and nothing that names a member.
 */
contract GroupBoard {
    uint256 private constant BN254_FR =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;
    /// @dev Grumpkin's group order, the BN254 base field: the range of a Schnorr response.
    uint256 private constant GRUMPKIN_ORDER =
        21888242871839275222246405745257275088696311157297823662689037894645226208583;

    /// @notice Most members one creation may seal copies for; bounds a member's restore work per post.
    uint256 public constant MAX_MEMBERS = 32;

    /// @dev `copies` is flat: member i's copy is `copies[2i]` (the ephemeral's x) and `copies[2i + 1]` (the sealed
    ///      secret).
    struct GroupCreation {
        uint256 gpkX;
        uint256 gpkY;
        uint256 threshold;
        uint256 transcriptDigest;
        uint256 secretCommit;
        uint256 nkX;
        uint256 nkY;
        uint256 vX;
        uint256 vY;
        uint256 sigRX;
        uint256 sigRY;
        uint256 sigZ;
        uint256[] copies;
    }

    error MemberCount(uint256 members);
    error OddCopyWords(uint256 words);
    error Threshold(uint256 threshold, uint256 members);
    error NonCanonicalWord(uint256 position);
    error ZeroEphemeral(uint256 member);
    error ResponseOutOfRange();

    event GroupCreated(GroupCreation creation);

    /// @notice Posts one group creation. Anyone may post; members accept only a creation their group key signed.
    function post(GroupCreation calldata creation) external {
        uint256 words = creation.copies.length;
        if (words % 2 != 0) revert OddCopyWords(words);
        uint256 members = words / 2;
        if (members == 0 || members > MAX_MEMBERS) revert MemberCount(members);
        if (creation.threshold == 0 || creation.threshold > members)
            revert Threshold(creation.threshold, members);
        _canonical(creation.gpkX, 0);
        _canonical(creation.gpkY, 1);
        _canonical(creation.transcriptDigest, 3);
        _canonical(creation.secretCommit, 4);
        _canonical(creation.nkX, 5);
        _canonical(creation.nkY, 6);
        _canonical(creation.vX, 7);
        _canonical(creation.vY, 8);
        _canonical(creation.sigRX, 9);
        _canonical(creation.sigRY, 10);
        if (creation.sigZ >= GRUMPKIN_ORDER) revert ResponseOutOfRange();
        for (uint256 i = 0; i < words; ++i) {
            _canonical(creation.copies[i], 12 + i);
            if (i % 2 == 0 && creation.copies[i] == 0)
                revert ZeroEphemeral(i / 2);
        }
        emit GroupCreated(creation);
    }

    function _canonical(uint256 word, uint256 position) private pure {
        if (word >= BN254_FR) revert NonCanonicalWord(position);
    }
}
