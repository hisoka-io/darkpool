// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

import {NoteLib} from "../../libraries/NoteLib.sol";
import {LibPoseidon2Yul} from "../../Poseidon/LibPoseidon2Yul.sol";
import {WotsKeccak} from "./WotsKeccak.sol";
import {KeyCurveNoPrecompile as KeyCurve} from "./KeyCurveNoPrecompile.sol";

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
 *      the last one used may rebind it. Nullifier nf = H_NF([(w * C_mint).x, psi, leaf_index]), with w checked
 *      against NK.x and C_mint shown to be of prime order.
 *      Points read from calldata: C_mint is multiplied, so it comes with a witness of prime order; without one, w
 *      and N - w would give two shared points and two nullifiers for a mint point outside the prime-order subgroup.
 *      NK arrives as its x alone and is recomputed as w * G, a point of prime order whenever it is not the
 *      identity, which is refused. AK.x and AK_d are only hashed into the owner, never multiplied, so the owner
 *      preimage is all they must satisfy.
 */
library HashExitLib {
    uint256 internal constant FR = NoteLib.FR;
    /// @dev The note format's NF tag.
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

    error EmergencyNotDeclared();
    error LeafAfterCutoff(uint256 leafIndex, uint256 cutoff);
    error PathTooLong(uint256 length);
    error UnsupportedNoteVersion(uint256 version);
    error UnsupportedNoteType(uint256 noteType);
    error RuleNoteRefused(uint256 conditionsHash);
    error GroupNoteNeedsBoundPayout();
    error OwnerMismatch();
    error ZeroRecoveryWord();
    error PayoutNotAuthorised();
    error KeyAlreadyUsed(uint256 key, uint256 nextKey);
    error FeeTooHigh(uint256 feeBps);
    error NullifierKeyMismatch();
    error MintPointNotPrimeOrder();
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

    /// @dev w == 0 reuses the shared x cached for (NK.x, c_mint_x). cMintEighth is any point with
    ///      8 * cMintEighth == C_mint.
    struct NullifierWitness {
        uint256 w;
        uint256 cMintY;
        uint256[2] cMintEighth;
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
        if (o.core[1] == NOTE_TYPE_GROUP && k.payoutWord == 0)
            revert GroupNoteNeedsBoundPayout();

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
        if (payout == address(0)) revert PayoutNotAuthorised();
        if (a.feeBps > MAX_FEE_BPS) revert FeeTooHigh(a.feeBps);
        if (a.key >= KEYS) revert NonCanonical(a.key);
        if (a.sig.length != WotsKeccak.LEN) revert PayoutNotAuthorised();
        bytes32 node = WotsKeccak.publicKey(
            a.seed,
            a.key,
            payoutDigest(address(this), payout, a.key, a.feeBps),
            a.sig
        );
        for (uint256 i; i < KEY_LEVELS; ++i) {
            node = (a.key >> i) & 1 == 1
                ? keccak256(abi.encode(a.keyPath[i], node))
                : keccak256(abi.encode(node, a.keyPath[i]));
        }
        rk = uint256(node) % FR;
        Binding storage b = s.bindingOf[rk];
        if (a.key < b.nextKey) {
            // The last recorded signature, presented again (copied into bind, or replayed): the binding stands.
            if (
                a.key + 1 != b.nextKey ||
                b.payout != payout ||
                b.feeBps != a.feeBps
            ) revert KeyAlreadyUsed(a.key, b.nextKey);
            return (rk, false);
        }
        (b.payout, b.feeBps, b.nextKey) = (
            payout,
            uint16(a.feeBps),
            uint8(a.key + 1)
        );
        recorded = true;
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

    /// @dev w must give NK.x (w and N - w do, and on a mint point of prime order both give the same shared x). The
    ///      shared x depends only on the address and the mint key, so it is cached after one check.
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
            if (!KeyCurve.mulHasX(KeyCurve.GX, KeyCurve.GY, n.w, nkX))
                revert NullifierKeyMismatch();
            if (!KeyCurve.isPrimeOrderPoint(o.core[6], n.cMintY, n.cMintEighth))
                revert MintPointNotPrimeOrder();
            if (!KeyCurve.mulHasX(o.core[6], n.cMintY, n.w, n.sharedX))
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
    ///      bit at an empty level is refused, as the circuits refuse it.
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
