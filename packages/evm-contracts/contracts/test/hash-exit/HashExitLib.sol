// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

import {NoteLib} from "../../libraries/NoteLib.sol";
import {LibPoseidon2Yul} from "../../Poseidon/LibPoseidon2Yul.sol";
import {WotsKeccak} from "./WotsKeccak.sol";
import {GrumpkinNoPrecompile as Grumpkin} from "./GrumpkinNoPrecompile.sol";

/**
 * @title HashExitLib
 * @notice The hash-only exit's checks as one external library the pool delegatecalls, so its runtime holds no call
 *         opcode of any kind: open the note, check its owner commits to the recovery word R, authorise the payout by
 *         the address's hash-only recovery keys, walk the lean path and recompute the note's own nullifier. The pool
 *         checks the root, spends the nullifier in its one set and pays.
 * @dev Owner format (docs/design/note-format.md): key owner H_OWNER([AK.x, NK.x, R]); account owner
 *      H_OWNER_ACCOUNT([handle, NK.x, W]) with W = H_OWNER_AUTHORITY([AK_d.x, AK_d.y, R]);
 *      R = H_RECOVERY([rk, payout_word]). With payout_word 0, rk is the keccak root of KEYS one-time WOTS+ public
 *      keys reduced mod Fr (packages/wallets/src/keys/wots.ts); key j may bind the payout once, and only a key above
 *      the last one used may rebind it. A group address is a key owner whose rk is
 *      rk_d = keccak(GROUP_RECOVERY_DOMAIN, rk_g, closed_d) mod Fr, where closed_d is the address's salt and
 *      rk_g = keccak(GROUP_ROOT_DOMAIN, t, keccak(mk_0 || ... || mk_{n-1})) commits to the threshold and one WOTS+ key
 *      root per member (packages/wallets/src/keys/groupDoor.ts); t members sign one group digest per binding, which is
 *      stored under rk_g so one rebind moves every address of the group. `note_type` is a wallet hint and selects
 *      nothing here: the owner preimage decides which door a note uses. Nullifier nf = H_NF([(w * C_mint).x, psi,
 *      leaf_index]) as circuits/shared/src/keys.nr, with w checked against NK.x.
 */
library HashExitLib {
    uint256 internal constant FR = NoteLib.FR;
    /// @dev circuits/shared/src/tags.nr NF.
    uint256 internal constant TAG_NF = 0xf70de79c250c01e8;
    uint256 internal constant NOTE_VERSION = 1;
    uint256 internal constant NOTE_TYPE_SINGLE = 0;
    uint256 internal constant NOTE_TYPE_GROUP = 1;
    uint256 internal constant MAX_DEPTH = 32;
    uint256 internal constant KEY_LEVELS = 2;
    uint256 internal constant KEYS = 1 << KEY_LEVELS;
    uint256 internal constant MAX_FEE_BPS = 500;
    bytes32 internal constant PAYOUT_DOMAIN =
        keccak256("hisoka.howl.exit.payout");
    bytes32 internal constant GROUP_PAYOUT_DOMAIN =
        keccak256("hisoka.howl.exit.group.payout");
    bytes32 internal constant GROUP_ROOT_DOMAIN =
        keccak256("hisoka.howl.exit.group.root");
    bytes32 internal constant GROUP_RECOVERY_DOMAIN =
        keccak256("hisoka.howl.exit.group.recovery");
    /// @dev GroupBoard.MAX_MEMBERS.
    uint256 internal constant MAX_MEMBERS = 32;

    error EmergencyNotDeclared();
    error LeafAfterCutoff(uint256 leafIndex, uint256 cutoff);
    error PathTooLong(uint256 length);
    error UnsupportedNoteVersion(uint256 version);
    error UnsupportedNoteType(uint256 noteType);
    error RuleNoteRefused(uint256 conditionsHash);
    error GroupDoorMalformed(uint256 threshold, uint256 members);
    error GroupOwnerForm();
    error QuorumShort(uint256 signers, uint256 threshold);
    error SignerOutOfOrder(uint256 position, uint256 member);
    error DoorKeyMismatch(uint256 member);
    error DuplicateDoorKey(uint256 member);
    error OwnerMismatch();
    error ZeroRecoveryWord();
    error PayoutNotAuthorised();
    error KeyAlreadyUsed(uint256 key, uint256 nextKey);
    error FeeTooHigh(uint256 feeBps);
    error NullifierKeyMismatch();
    error SharedPointMismatch();
    error NullifierPointUnknown();
    error NonCanonical(uint256 value);

    struct NoteOpening {
        /// version, note_type, conditions_hash, owner, psi, parents, c_mint_x
        uint256[7] core;
        uint256 assetId;
        uint256 value;
        uint256 leafIndex;
    }

    struct OwnerOpening {
        bool isAccount;
        /// AK.x for a key owner, the handle for an account owner
        uint256 first;
        /// account only: AK_d
        uint256 authorityX;
        uint256 authorityY;
        uint256 nkX;
        /// 0, or a 160-bit payout bound in R
        uint256 payoutWord;
        /// read with a bound payout or a stored binding; a signed binding recovers it
        uint256 rk;
    }

    /// @dev w == 0 reuses the shared x cached for (NK.x, c_mint_x).
    struct NullifierWitness {
        uint256 w;
        uint256 cMintY;
        uint256 sharedX;
    }

    /// @dev Empty (`sig.length == 0`) when the address's stored binding pays.
    struct PayoutSignature {
        bytes32 seed;
        uint256 key;
        uint256 feeBps;
        bytes32[KEY_LEVELS] keyPath;
        bytes32[] sig;
    }

    /// @dev One member's WOTS+ signature over the group digest: `member` is its position in `doorKeys`.
    struct DoorSignature {
        uint256 member;
        bytes32 seed;
        bytes32[KEY_LEVELS] keyPath;
        bytes32[] sig;
    }

    /// @dev A group address's door. With `signers` given (at least `threshold`, members strictly increasing), key
    ///      `key` of each binds `payout` at `feeBps` for every address of the group, under rk_g recomputed from
    ///      `threshold` and `doorKeys`. With `signers` empty, the binding stored under `rkG` pays.
    struct GroupDoor {
        uint256 threshold;
        uint256[] doorKeys;
        uint256 rkG;
        uint256 closed;
        uint256 key;
        uint256 feeBps;
        DoorSignature[] signers;
    }

    /// @dev One slot: where the address's notes pay, the fee rate of the signature that set it (kept only to recognise
    ///      that signature when it is presented again), the next usable key.
    struct Binding {
        address payout;
        uint16 feeBps;
        uint8 nextKey;
    }

    struct Layout {
        mapping(uint256 => Binding) bindingOf;
        mapping(bytes32 => uint256) sharedXPlusOne;
    }

    struct Checked {
        uint256 nf;
        uint256 root;
        uint256 rk;
        address to;
        uint256 feeBps;
    }

    /// @notice The message a payout binding covers; `pool` is the contract that holds the notes.
    function payoutDigest(
        address pool,
        address payout,
        uint256 key,
        uint256 feeBps
    ) internal view returns (bytes32) {
        return
            keccak256(
                abi.encode(
                    PAYOUT_DOMAIN,
                    block.chainid,
                    pool,
                    payout,
                    key,
                    feeBps
                )
            );
    }

    /// @notice The message every signing member of a group signs to bind `payout` at `feeBps` with key `key`.
    function groupPayoutDigest(
        address pool,
        uint256 rkG,
        address payout,
        uint256 key,
        uint256 feeBps
    ) internal view returns (bytes32) {
        return
            keccak256(
                abi.encode(
                    GROUP_PAYOUT_DOMAIN,
                    block.chainid,
                    pool,
                    rkG,
                    payout,
                    key,
                    feeBps
                )
            );
    }

    /// @notice rk_g: the threshold and the members' door key roots, in member order.
    function groupRoot(
        uint256 threshold,
        uint256[] calldata doorKeys
    ) internal pure returns (uint256) {
        return
            uint256(
                keccak256(
                    abi.encode(
                        GROUP_ROOT_DOMAIN,
                        threshold,
                        keccak256(abi.encodePacked(doorKeys))
                    )
                )
            );
    }

    /// @notice rk_d of one group address: rk_g under the address's salt, reduced to the field the owner absorbs.
    function groupRecoveryKey(
        uint256 rkG,
        uint256 closed
    ) internal pure returns (uint256) {
        return
            uint256(keccak256(abi.encode(GROUP_RECOVERY_DOMAIN, rkG, closed))) %
            FR;
    }

    /// @notice Every check of a hash exit except the root lookup and the nullifier set, which the caller owns.
    ///         Records a signed payout binding and the shared x on first use. Only the exit that records a signature's
    ///         binding pays its signed fee: a stored binding, or a signature presented again, pays none.
    function check(
        Layout storage s,
        bool opened,
        uint256 cutoff,
        NoteOpening calldata o,
        uint256[] calldata siblings,
        OwnerOpening calldata k,
        NullifierWitness calldata n,
        PayoutSignature calldata a,
        address payout
    ) external returns (Checked memory c) {
        if (!opened) revert EmergencyNotDeclared();
        if (o.leafIndex >= cutoff) revert LeafAfterCutoff(o.leafIndex, cutoff);
        _checkTerms(o);

        if (k.payoutWord != 0) {
            if (k.payoutWord >> 160 != 0) revert NonCanonical(k.payoutWord);
            (c.rk, c.to) = (k.rk, address(uint160(k.payoutWord)));
        } else if (a.sig.length != 0) {
            bool recorded;
            (c.rk, recorded) = _bind(s, a, payout);
            c.to = payout;
            if (recorded) c.feeBps = a.feeBps;
        } else {
            address bound = s.bindingOf[k.rk].payout;
            if (bound == address(0)) revert PayoutNotAuthorised();
            (c.rk, c.to) = (k.rk, bound);
        }
        if (_owner(k, c.rk) != o.core[3]) revert OwnerMismatch();

        c.root = _root(_leaf(o), o.leafIndex, siblings);
        c.nf = _nullifier(s, o, k.nkX, n);
    }

    /// @notice The group door: as `check`, for a note at a group address (a key owner whose rk is rk_d). The binding,
    ///         its key record and any owed claim sit under rk_g, so a quorum binds once for every address of the group.
    function checkGroup(
        Layout storage s,
        bool opened,
        uint256 cutoff,
        NoteOpening calldata o,
        uint256[] calldata siblings,
        OwnerOpening calldata k,
        NullifierWitness calldata n,
        GroupDoor calldata g,
        address payout
    ) external returns (Checked memory c) {
        if (!opened) revert EmergencyNotDeclared();
        if (o.leafIndex >= cutoff) revert LeafAfterCutoff(o.leafIndex, cutoff);
        _checkTerms(o);
        if (k.isAccount || k.payoutWord != 0) revert GroupOwnerForm();
        if (g.signers.length != 0) {
            bool recorded;
            (c.rk, recorded) = _bindGroup(s, g, payout);
            c.to = payout;
            if (recorded) c.feeBps = g.feeBps;
        } else {
            address bound = s.bindingOf[g.rkG].payout;
            if (bound == address(0)) revert PayoutNotAuthorised();
            (c.rk, c.to) = (g.rkG, bound);
        }
        if (g.closed >= FR) revert NonCanonical(g.closed);
        if (_owner(k, groupRecoveryKey(c.rk, g.closed)) != o.core[3])
            revert OwnerMismatch();

        c.root = _root(_leaf(o), o.leafIndex, siblings);
        c.nf = _nullifier(s, o, k.nkX, n);
    }

    /// @notice A quorum binds (or rebinds, with a later key) a group's payout with no note. Returns rk_g.
    function bindGroup(
        Layout storage s,
        GroupDoor calldata g,
        address payout
    ) external returns (uint256 rkG) {
        (rkG, ) = _bindGroup(s, g, payout);
    }

    /// @notice Bind (or rebind, with a later key) an address's payout with no note: the owner's only way to move
    ///         where its unpaid claims go. Returns rk.
    function bind(
        Layout storage s,
        PayoutSignature calldata a,
        address payout
    ) external returns (uint256 rk) {
        (rk, ) = _bind(s, a, payout);
    }

    function _bind(
        Layout storage s,
        PayoutSignature calldata a,
        address payout
    ) private returns (uint256 rk, bool recorded) {
        _checkTermsOfBinding(payout, a.key, a.feeBps);
        rk = _keyRootOf(
            a.seed,
            a.key,
            payoutDigest(address(this), payout, a.key, a.feeBps),
            a.keyPath,
            a.sig
        );
        recorded = _record(s.bindingOf[rk], a.key, payout, a.feeBps);
    }

    /// @dev Every signer's key `g.key` must recover the door key root at its member position. Positions strictly
    ///      increase and no two signers hold one door key root, so t signatures are t distinct door keys even when a
    ///      door repeats a key at two positions.
    function _bindGroup(
        Layout storage s,
        GroupDoor calldata g,
        address payout
    ) private returns (uint256 rkG, bool recorded) {
        _checkTermsOfBinding(payout, g.key, g.feeBps);
        uint256 members = g.doorKeys.length;
        if (
            members == 0 ||
            members > MAX_MEMBERS ||
            g.threshold == 0 ||
            g.threshold > members
        ) revert GroupDoorMalformed(g.threshold, members);
        if (g.signers.length < g.threshold)
            revert QuorumShort(g.signers.length, g.threshold);
        rkG = groupRoot(g.threshold, g.doorKeys);
        bytes32 digest = groupPayoutDigest(
            address(this),
            rkG,
            payout,
            g.key,
            g.feeBps
        );
        uint256 next;
        for (uint256 i; i < g.signers.length; ++i) {
            DoorSignature calldata d = g.signers[i];
            if (d.member < next || d.member >= members)
                revert SignerOutOfOrder(i, d.member);
            next = d.member + 1;
            uint256 root = g.doorKeys[d.member];
            for (uint256 j; j < i; ++j)
                if (g.doorKeys[g.signers[j].member] == root)
                    revert DuplicateDoorKey(d.member);
            if (_keyRootOf(d.seed, g.key, digest, d.keyPath, d.sig) != root)
                revert DoorKeyMismatch(d.member);
        }
        recorded = _record(s.bindingOf[rkG], g.key, payout, g.feeBps);
    }

    function _checkTermsOfBinding(
        address payout,
        uint256 key,
        uint256 feeBps
    ) private pure {
        if (payout == address(0)) revert PayoutNotAuthorised();
        if (feeBps > MAX_FEE_BPS) revert FeeTooHigh(feeBps);
        if (key >= KEYS) revert NonCanonical(key);
    }

    /// @dev The WOTS+ public key `sig` recovers over `digest`, folded along `keyPath` to its key root, mod p.
    function _keyRootOf(
        bytes32 seed,
        uint256 key,
        bytes32 digest,
        bytes32[KEY_LEVELS] calldata keyPath,
        bytes32[] calldata sig
    ) private pure returns (uint256) {
        if (sig.length != WotsKeccak.LEN) revert PayoutNotAuthorised();
        bytes32 node = WotsKeccak.publicKey(seed, key, digest, sig);
        for (uint256 i; i < KEY_LEVELS; ++i) {
            node = (key >> i) & 1 == 1
                ? keccak256(abi.encode(keyPath[i], node))
                : keccak256(abi.encode(node, keyPath[i]));
        }
        return uint256(node) % FR;
    }

    /// @dev Records key `key`'s binding unless a later key is in use. The last recorded binding presented again
    ///      (copied into a bind, or replayed) stands and records nothing.
    function _record(
        Binding storage b,
        uint256 key,
        address payout,
        uint256 feeBps
    ) private returns (bool) {
        if (key < b.nextKey) {
            if (
                key + 1 != b.nextKey || b.payout != payout || b.feeBps != feeBps
            ) revert KeyAlreadyUsed(key, b.nextKey);
            return false;
        }
        (b.payout, b.feeBps, b.nextKey) = (
            payout,
            uint16(feeBps),
            uint8(key + 1)
        );
        return true;
    }

    function _checkTerms(NoteOpening calldata o) private pure {
        for (uint256 i; i < 7; ++i)
            if (o.core[i] >= FR) revert NonCanonical(o.core[i]);
        if (o.core[0] != NOTE_VERSION) revert UnsupportedNoteVersion(o.core[0]);
        if (o.core[1] != NOTE_TYPE_SINGLE && o.core[1] != NOTE_TYPE_GROUP)
            revert UnsupportedNoteType(o.core[1]);
        if (o.core[2] != 0) revert RuleNoteRefused(o.core[2]);
    }

    function _owner(
        OwnerOpening calldata k,
        uint256 rk
    ) private pure returns (uint256) {
        if (rk >= FR) revert NonCanonical(rk);
        if (k.first >= FR) revert NonCanonical(k.first);
        if (k.nkX >= FR) revert NonCanonical(k.nkX);
        if (k.authorityX >= FR) revert NonCanonical(k.authorityX);
        if (k.authorityY >= FR) revert NonCanonical(k.authorityY);
        uint256 r = _perm0(
            rk,
            k.payoutWord,
            0,
            (2 << 64) + NoteLib.TAG_RECOVERY
        );
        if (r == 0) revert ZeroRecoveryWord();
        if (!k.isAccount)
            return _perm0(k.first, k.nkX, r, (3 << 64) + NoteLib.TAG_OWNER);
        uint256 w = _perm0(
            k.authorityX,
            k.authorityY,
            r,
            (3 << 64) + NoteLib.TAG_OWNER_AUTHORITY
        );
        return _perm0(k.first, k.nkX, w, (3 << 64) + NoteLib.TAG_OWNER_ACCOUNT);
    }

    /// @dev w must give NK.x (w and q - w do, and both give the same shared x). The shared x depends only on the
    ///      address and the mint key, so it is cached after one check.
    function _nullifier(
        Layout storage s,
        NoteOpening calldata o,
        uint256 nkX,
        NullifierWitness calldata n
    ) private returns (uint256) {
        bytes32 slot = keccak256(abi.encode(nkX, o.core[6]));
        uint256 shared;
        if (n.w == 0) {
            shared = s.sharedXPlusOne[slot];
            if (shared == 0) revert NullifierPointUnknown();
            unchecked {
                --shared;
            }
        } else {
            if (!Grumpkin.mulHasX(Grumpkin.GX, Grumpkin.GY, n.w, nkX))
                revert NullifierKeyMismatch();
            if (!Grumpkin.mulHasX(o.core[6], n.cMintY, n.w, n.sharedX))
                revert SharedPointMismatch();
            shared = n.sharedX;
            s.sharedXPlusOne[slot] = shared + 1;
        }
        return _perm0(shared, o.core[4], o.leafIndex, (3 << 64) + TAG_NF);
    }

    /// @dev The one copy of the permutation in this library: every hash below goes through it.
    function _perm(
        uint256 a,
        uint256 b,
        uint256 c,
        uint256 d
    ) private pure returns (uint256, uint256, uint256, uint256) {
        return LibPoseidon2Yul.permutation(a, b, c, d);
    }

    function _perm0(
        uint256 a,
        uint256 b,
        uint256 c,
        uint256 iv
    ) private pure returns (uint256 out) {
        (out, , , ) = _perm(a, b, c, iv);
    }

    /// @dev leaf = H_LEAF([H_CORE(core), asset_id, value]); core words are canonical (checked in _checkTerms).
    function _leaf(NoteOpening calldata o) private pure returns (uint256) {
        if (o.value >> 128 != 0) revert NonCanonical(o.value);
        if (o.assetId >> 232 != 0) revert NonCanonical(o.assetId);
        uint256[7] calldata c = o.core;
        (uint256 s0, uint256 s1, uint256 s2, uint256 s3) = _perm(
            c[0],
            c[1],
            c[2],
            (7 << 64) + NoteLib.TAG_CORE
        );
        (s0, s1, s2, s3) = _perm(s0 + c[3], s1 + c[4], s2 + c[5], s3);
        (s0, , , ) = _perm(s0 + c[6], s1, s2, s3);
        return _perm0(s0, o.assetId, o.value, (3 << 64) + NoteLib.TAG_LEAF);
    }

    /// @dev The lean walk of MerkleTreeLib: an empty sibling passes the node up unhashed, else
    ///      Poseidon2([left, right, level]). A lean tree has an empty sibling only on its right edge, so a set index
    ///      bit at an empty level is refused, as circuits/shared/src/lib.nr refuses it.
    function _root(
        uint256 leaf,
        uint256 leafIndex,
        uint256[] calldata siblings
    ) private pure returns (uint256 node) {
        if (siblings.length > MAX_DEPTH) revert PathTooLong(siblings.length);
        if (leafIndex >> siblings.length != 0) revert NonCanonical(leafIndex);
        node = leaf;
        for (uint256 i; i < siblings.length; ++i) {
            uint256 s = siblings[i];
            if (s == 0) {
                if ((leafIndex >> i) & 1 == 1) revert NonCanonical(leafIndex);
                continue;
            }
            node = (leafIndex >> i) & 1 == 1
                ? _perm0(s, node, i, 3 << 64)
                : _perm0(node, s, i, 3 << 64);
        }
    }
}
