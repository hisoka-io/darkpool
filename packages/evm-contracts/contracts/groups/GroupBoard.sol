// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

/**
 * @title GroupBoard
 * @notice Public, append-only board for group creations. A creation carries the group's FROST key, the commitment to
 *         its random secret, the group's nullifier and viewing points, the GJKR transcript digest, one sealed copy of
 *         the secret per member, each member's acknowledgement under its copy key, the group key's Schnorr
 *         signature, the pool the group's addresses belong to and one hash-only door key root per member (the
 *         group's recovery key commits to the threshold and these roots). The board holds no state and no funds and
 *         sits outside every spend path; it checks only shape, field range and that no door key repeats. Each
 *         member checks the signature, its own copy, its own door key, the threshold and member count its DKG run
 *         fixed, and its own acknowledgement off chain before using a group, so a post it never acknowledged is
 *         ignored, never trusted. The event payload shows each group's member count and nothing that names a
 *         member; the posting account is public, so a post goes through a relayer or an account unlinked to any
 *         member.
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
    ///      secret). `acks` is flat: member i's acknowledgement is `acks[3i]`, `acks[3i + 1]` (its nonce point) and
    ///      `acks[3i + 2]` (its response, a BN254 Fr element as the off-chain Schnorr form requires). `pool` is the
    ///      pool contract's address as a word; `doorKeys[i]` is member i's door key root, a field element.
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
        uint256[] acks;
        uint256 pool;
        uint256[] doorKeys;
    }

    error MemberCount(uint256 members);
    error OddCopyWords(uint256 words);
    error Threshold(uint256 threshold, uint256 members);
    error NonCanonicalWord(uint256 position);
    error ZeroEphemeral(uint256 member);
    error ResponseOutOfRange();
    error AckWords(uint256 words, uint256 members);
    error PoolWord(uint256 pool);
    error DoorKeyWords(uint256 words, uint256 members);
    error DuplicateDoorKey(uint256 first, uint256 second);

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
        uint256 ackWords = creation.acks.length;
        if (ackWords != 3 * members) revert AckWords(ackWords, members);
        for (uint256 i = 0; i < ackWords; ++i)
            _canonical(creation.acks[i], 12 + words + i);
        if (creation.pool == 0 || creation.pool >> 160 != 0)
            revert PoolWord(creation.pool);
        if (creation.doorKeys.length != members)
            revert DoorKeyWords(creation.doorKeys.length, members);
        for (uint256 i = 0; i < members; ++i) {
            uint256 key = creation.doorKeys[i];
            _canonical(key, 12 + words + ackWords + i);
            for (uint256 j = 0; j < i; ++j)
                if (creation.doorKeys[j] == key) revert DuplicateDoorKey(j, i);
        }
        emit GroupCreated(creation);
    }

    function _canonical(uint256 word, uint256 position) private pure {
        if (word >= BN254_FR) revert NonCanonicalWord(position);
    }
}
