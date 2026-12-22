// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

/**
 * @title GroupBoard
 * @notice Public, append-only board for group creations. A creation carries the group's FROST key, the commitment to
 *         its random secret, the group's nullifier and viewing points, the GJKR transcript digest, one sealed copy of
 *         the secret per member, each member's acknowledgement under its copy key and the group key's Schnorr
 *         signature. The board holds no state and no funds and sits outside every spend path; it checks only shape
 *         and field range. Each member checks the signature, its own copy and its own acknowledgement off chain
 *         before using a group, so a post it never acknowledged is ignored, never trusted. The event payload shows
 *         each group's member count and nothing that names a member; the posting account is public, so a post goes
 *         through a relayer or an account unlinked to any member.
 * @dev No point is checked on chain, because nothing on chain reads one and a member ignores a post that fails its
 *      own check. The member's check, on a key curve of cofactor 8: the group key and the nullifier and viewing
 *      points become note keys, which the circuits take only as points of prime order, so on the curve is too little
 *      for them; the same holds for a copy's ephemeral, lifted from its x. For the signature's and each
 *      acknowledgement's nonce point on the curve is enough: under a key of prime order the Schnorr equation fixes
 *      it as a point of that order.
 */
contract GroupBoard {
    /// @dev The key curve's base field, the BLS12-381 scalar field: the range of a coordinate and of a hash.
    uint256 private constant COORDINATE_FIELD =
        0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001;
    /// @dev The order of the key curve's prime-order subgroup: the range of a Schnorr response.
    uint256 private constant GROUP_ORDER =
        0x0e7db4ea6533afa906673b0101343b00a6682093ccc81082d0970e5ed6f72cb7;

    /// @notice Most members one creation may seal copies for; bounds a member's restore work per post.
    uint256 public constant MAX_MEMBERS = 32;

    /// @dev `copies` is flat: member i's copy is `copies[2i]` (the ephemeral's x) and `copies[2i + 1]` (the sealed
    ///      secret). `acks` is flat: member i's acknowledgement is `acks[3i]`, `acks[3i + 1]` (its nonce point) and
    ///      `acks[3i + 2]` (its response, below the group order like the signature's).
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
    }

    error MemberCount(uint256 members);
    error OddCopyWords(uint256 words);
    error Threshold(uint256 threshold, uint256 members);
    error NonCanonicalWord(uint256 position);
    error ZeroEphemeral(uint256 member);
    error ResponseOutOfRange();
    error AckWords(uint256 words, uint256 members);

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
        if (creation.sigZ >= GROUP_ORDER) revert ResponseOutOfRange();
        for (uint256 i = 0; i < words; ++i) {
            _canonical(creation.copies[i], 12 + i);
            if (i % 2 == 0 && creation.copies[i] == 0)
                revert ZeroEphemeral(i / 2);
        }
        uint256 ackWords = creation.acks.length;
        if (ackWords != 3 * members) revert AckWords(ackWords, members);
        for (uint256 i = 0; i < ackWords; ++i) {
            if (i % 3 == 2) {
                if (creation.acks[i] >= GROUP_ORDER)
                    revert ResponseOutOfRange();
            } else {
                _canonical(creation.acks[i], 12 + words + i);
            }
        }
        emit GroupCreated(creation);
    }

    function _canonical(uint256 word, uint256 position) private pure {
        if (word >= COORDINATE_FIELD) revert NonCanonicalWord(position);
    }
}
