// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

/**
 * @title DisclosureLog
 * @notice Public, append-only record of compliance disclosures, outside every spend path. A disclosure is logged
 *         first as a commitment, so the request, the notes it names and the committee's partial decryptions stay
 *         hidden while a seal holds. After the seal the preimage is revealed: the order hash it answers and, for
 *         each disclosed note, every member's partial decryption D_i = c_i * eph_pub with its Chaum-Pedersen
 *         proof (A, B, z). Anyone checks a revealed entry against the member verification keys in the compliance
 *         key ceremony transcript, and anyone can then recompute each disclosed note's content key, so a reveal
 *         makes each named note's fields, nullifier and spend link readable by every chain reader, permanently. The
 *         log holds no member list; an entry earns its meaning from proofs that verify, and the contract checks only
 *         shape and field range.
 * @dev No point is checked on chain, because nothing on chain reads one and an entry that fails a reader's check
 *      is ignored, never trusted. The reader's check, on a key curve of cofactor 8: D_i must be a point of prime
 *      order. On the curve is too little for D_i: a member can draw nonces until its challenge is a multiple of 2,
 *      4 or 8, and D_i moved by a point of that order then passes both equations and yields another content key.
 *      For A and B on the curve is enough: with the verification key, eph_pub and D_i of prime order the two
 *      equations fix them as points of that order.
 */
contract DisclosureLog {
    /// @dev The key curve's base field, the BLS12-381 scalar field: the range of a coordinate.
    uint256 private constant COORDINATE_FIELD =
        0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001;
    /// @dev The order of the key curve's prime-order subgroup: the range of a proof's response scalar.
    uint256 private constant GROUP_ORDER =
        0x0e7db4ea6533afa906673b0101343b00a6682093ccc81082d0970e5ed6f72cb7;

    /// @notice Longest seal a commitment may declare, so every logged disclosure has a reveal date.
    uint64 public constant MAX_SEAL = 730 days;

    bytes32 public constant COMMITMENT_DOMAIN = keccak256("hisoka.disclosure");

    struct Partial {
        uint256 memberId;
        uint256 dX;
        uint256 dY;
        uint256 aX;
        uint256 aY;
        uint256 bX;
        uint256 bY;
        uint256 z;
    }

    struct NoteDisclosure {
        uint256 leafIndex;
        uint256 keyVersion;
        Partial[] partials;
    }

    struct Entry {
        bytes32 commitment;
        uint64 committedAt;
        uint64 sealedUntil;
        bool revealed;
    }

    mapping(uint256 => Entry) private _entries;
    uint256 public nextId;

    error ZeroCommitment();
    error SealTooLong(uint64 sealedUntil, uint64 latest);
    error SealInPast(uint64 sealedUntil);
    error UnknownDisclosure(uint256 id);
    error AlreadyRevealed(uint256 id);
    error StillSealed(uint256 id, uint64 sealedUntil);
    error CommitmentMismatch(uint256 id);
    error NoNotes();
    error NoPartials(uint256 noteIndex);
    error MemberIdsNotIncreasing(uint256 noteIndex, uint256 memberId);
    error NonCanonicalCoordinate(uint256 noteIndex, uint256 memberId);

    event DisclosureCommitted(
        uint256 indexed id,
        bytes32 commitment,
        uint64 sealedUntil,
        address indexed committer
    );
    event DisclosureRevealed(
        uint256 indexed id,
        bytes32 orderHash,
        NoteDisclosure[] notes
    );

    /// @notice Log a sealed disclosure. `commitment` is `disclosureCommitment(orderHash, notes, salt)`.
    function commit(
        bytes32 commitment,
        uint64 sealedUntil
    ) external returns (uint256 id) {
        if (commitment == bytes32(0)) revert ZeroCommitment();
        uint64 nowTs = uint64(block.timestamp);
        if (sealedUntil < nowTs) revert SealInPast(sealedUntil);
        if (sealedUntil > nowTs + MAX_SEAL)
            revert SealTooLong(sealedUntil, nowTs + MAX_SEAL);
        id = nextId++;
        _entries[id] = Entry(commitment, nowTs, sealedUntil, false);
        emit DisclosureCommitted(id, commitment, sealedUntil, msg.sender);
    }

    /// @notice Publish a commitment's preimage once its seal has passed. Anyone holding the preimage may call.
    function reveal(
        uint256 id,
        bytes32 orderHash,
        NoteDisclosure[] calldata notes,
        bytes32 salt
    ) external {
        Entry storage e = _entries[id];
        if (e.commitment == bytes32(0)) revert UnknownDisclosure(id);
        if (e.revealed) revert AlreadyRevealed(id);
        if (block.timestamp < e.sealedUntil)
            revert StillSealed(id, e.sealedUntil);
        _checkShape(notes);
        if (disclosureCommitment(orderHash, notes, salt) != e.commitment)
            revert CommitmentMismatch(id);
        e.revealed = true;
        emit DisclosureRevealed(id, orderHash, notes);
    }

    /// @notice The commitment a sealed disclosure is logged under.
    function disclosureCommitment(
        bytes32 orderHash,
        NoteDisclosure[] calldata notes,
        bytes32 salt
    ) public pure returns (bytes32) {
        return keccak256(abi.encode(COMMITMENT_DOMAIN, orderHash, notes, salt));
    }

    /// @notice A logged disclosure; an unknown id returns the zero entry.
    function entry(uint256 id) external view returns (Entry memory) {
        return _entries[id];
    }

    function _checkShape(NoteDisclosure[] calldata notes) private pure {
        if (notes.length == 0) revert NoNotes();
        for (uint256 n = 0; n < notes.length; n++) {
            Partial[] calldata partials = notes[n].partials;
            if (partials.length == 0) revert NoPartials(n);
            uint256 previous = 0;
            for (uint256 k = 0; k < partials.length; k++) {
                Partial calldata p = partials[k];
                if (p.memberId <= previous)
                    revert MemberIdsNotIncreasing(n, p.memberId);
                previous = p.memberId;
                if (
                    p.dX >= COORDINATE_FIELD ||
                    p.dY >= COORDINATE_FIELD ||
                    p.aX >= COORDINATE_FIELD ||
                    p.aY >= COORDINATE_FIELD ||
                    p.bX >= COORDINATE_FIELD ||
                    p.bY >= COORDINATE_FIELD ||
                    p.z >= GROUP_ORDER
                ) revert NonCanonicalCoordinate(n, p.memberId);
            }
        }
    }
}
