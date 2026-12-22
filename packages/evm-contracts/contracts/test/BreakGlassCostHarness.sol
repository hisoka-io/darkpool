// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

import {NoteLib} from "../libraries/NoteLib.sol";
import {LibPoseidon2Yul} from "../Poseidon/LibPoseidon2Yul.sol";
import {Poseidon2} from "../Poseidon/Poseidon2.sol";
import {Field} from "../Poseidon/Field.sol";
import {KeyCurveNoPrecompile as KeyCurve} from "./hash-exit/KeyCurveNoPrecompile.sol";

/**
 * @title BreakGlassCostHarness
 * @notice Gas bench only, never deployed: what a proof-free exit of one key-owned note costs on chain with the note
 *         format of docs/design/note-format.md. It recomputes core and leaf, walks the depth-32 lean path against a
 *         root saved before the emergency, checks the owner H_OWNER(AK.x, NK.x, R), derives the nullifier
 *         H_NF((w*C_mint).x, psi, leaf_index) and checks a Schnorr signature by AK over the exit. The nullifier
 *         scalar is either revealed (`exit`: w*G must name NK) or kept hidden behind a Chaum-Pedersen proof that
 *         log_G(NK) == log_C(X) (`exitHidden`).
 * @dev The key curve and its arithmetic are KeyCurveNoPrecompile's: points as (x, y) with x the coordinate negation
 *      keeps, complete addition, scalars below the prime group order N. Schnorr as the wallet signs it:
 *      c = Poseidon2(domain, R.x, R.y, AK.x, AK.y, m), e = (2^251 + 1 + (c mod 2^252)) mod N, z*G == R + e*AK. The
 *      signed message and the Chaum-Pedersen challenge here are bench shapes, not a fixed format.
 *      Points read from calldata, on a curve of cofactor 8: C_mint and X are multiplied into a nullifier, so each comes
 *      with a witness of prime order; a prover who draws nonces until the multiplier of X is a multiple of a small
 *      order could otherwise move X by a point of that order and take a second nullifier for one note. For AK, NK, R,
 *      A1 and A2 on the curve is enough: the owner fixes AK.x and NK.x, the two exact equations then fix R, A1 and A2,
 *      and with C_mint and X of prime order the proof leaves one X whatever small part NK carries. An AK or an NK that
 *      is the identity is refused.
 */
contract BreakGlassCostHarness {
    /// @dev KeyCurveNoPrecompile.P, as a literal so that assembly can read it.
    uint256 private constant P =
        0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001;
    uint256 private constant N = KeyCurve.N;
    uint256 private constant GX = KeyCurve.GX;
    uint256 private constant GY = KeyCurve.GY;
    uint256 private constant SCHNORR_DOMAIN =
        0x1aed2865f0df5d7c4317dd156de4b3a2a106b6068226a33f8a762d135fd0e932;
    uint256 private constant CHALLENGE_OFFSET = (1 << 251) + 1;
    uint256 private constant CHALLENGE_MASK = (1 << 252) - 1;
    uint256 private constant TAG_NF = 0xf70de79c250c01e8;
    uint256 private constant DLEQ_DOMAIN =
        uint256(keccak256("hisoka.howl.breakglass.dleq")) % NoteLib.FR;
    uint256 private constant DEPTH = 32;

    error NotOnCurve();
    error NotPrimeOrder();
    error RootNotBeforeEmergency(uint256 root);
    error OwnerMismatch();
    error RuleNoteRefused();
    error ScalarNotForKey();
    error BadSignature();
    error BadEqualityProof();
    error AlreadySpent(uint256 nullifier);

    /// @dev cMintEighth is any point with 8 * cMintEighth == C_mint.
    struct Opening {
        uint256[7] core;
        uint256 asset;
        uint256 value;
        uint256 leafIndex;
        uint256 cMintY;
        uint256[2] cMintEighth;
    }

    struct Keys {
        uint256[2] ak;
        uint256[2] nk;
        uint256 recovery;
    }

    struct Signature {
        uint256[2] r;
        uint256 z;
    }

    /// @dev log_G(NK) == log_C(X): s*G == A1 + c*NK and s*C == A2 + c*X. xEighth is any point with 8 * xEighth == X.
    struct EqualityProof {
        uint256[2] x;
        uint256[2] xEighth;
        uint256[2] a1;
        uint256[2] a2;
        uint256 s;
    }

    mapping(uint256 => uint64) public rootTime;
    mapping(uint256 => bool) public spent;
    uint64 public emergencySince;

    function saveRoot(uint256 root, uint64 at) external {
        rootTime[root] = at;
    }

    function declareEmergency(uint64 since) external {
        emergencySince = since;
    }

    /// @notice Break-glass exit revealing the per-address nullifier scalar w.
    function exit(
        Opening calldata o,
        uint256[DEPTH] calldata siblings,
        Keys calldata k,
        uint256 w,
        Signature calldata sig,
        address recipient
    ) external returns (uint256 nf) {
        _checkNote(o, siblings, k);
        (uint256 nkX, uint256 nkY) = _mulAffine(GX, GY, w);
        if (nkX != k.nk[0] || nkY == 0) revert ScalarNotForKey();
        (uint256 xX, ) = _mulAffine(o.core[6], o.cMintY, w);
        nf = _spend(o, xX, k, sig, recipient);
    }

    /// @notice Break-glass exit that keeps w hidden: a Chaum-Pedersen proof binds X = w*C_mint to NK = w*G.
    function exitHidden(
        Opening calldata o,
        uint256[DEPTH] calldata siblings,
        Keys calldata k,
        EqualityProof calldata e,
        Signature calldata sig,
        address recipient
    ) external returns (uint256 nf) {
        _checkNote(o, siblings, k);
        if (!_verifyEquality(k.nk, [o.core[6], o.cMintY], e))
            revert BadEqualityProof();
        nf = _spend(o, e.x[0], k, sig, recipient);
    }

    /// @notice s*(x, y) in affine coordinates for s below the group order, for parity against the wallet's curve
    ///         code.
    function scalarMul(
        uint256 x,
        uint256 y,
        uint256 s
    ) external view returns (uint256, uint256) {
        return _mulAffine(x, y, s);
    }

    function isPrimeOrderPoint(
        uint256[2] calldata point,
        uint256[2] calldata eighth
    ) external pure returns (bool) {
        return KeyCurve.isPrimeOrderPoint(point[0], point[1], eighth);
    }

    function verifySchnorr(
        uint256[2] calldata ak,
        Signature calldata sig,
        uint256 m
    ) external view returns (bool) {
        return _verifySchnorr(ak, sig, m);
    }

    /// @notice The equality proof alone, for `c` of prime order with its witness `cEighth`.
    function verifyEquality(
        uint256[2] calldata nk,
        uint256[2] calldata c,
        uint256[2] calldata cEighth,
        EqualityProof calldata e
    ) external view returns (bool) {
        return
            KeyCurve.isPrimeOrderPoint(c[0], c[1], cEighth) &&
            _verifyEquality(nk, c, e);
    }

    /// @notice The message the exit's signature covers.
    function exitMessage(
        uint256 nf,
        address recipient
    ) public view returns (uint256) {
        uint256[] memory input = new uint256[](4);
        input[0] = nf;
        input[1] = uint256(uint160(recipient));
        input[2] = block.chainid;
        input[3] = uint256(uint160(address(this)));
        return NoteLib.taggedHash(0, input);
    }

    /// @notice Gas of `n` Poseidon2 permutations through the inlined Yul library and through the linked one.
    function permutationCost(
        uint256 n
    ) external view returns (uint256 yul, uint256 linked) {
        uint256 s = 1;
        uint256 g = gasleft();
        for (uint256 i; i < n; ++i) s = LibPoseidon2Yul.hash_3(s, i, 7);
        yul = g - gasleft();
        g = gasleft();
        for (uint256 i; i < n; ++i)
            s = Field.Type.unwrap(
                Poseidon2.hash_3(
                    Field.Type.wrap(s),
                    Field.Type.wrap(i),
                    Field.Type.wrap(7)
                )
            );
        linked = g - gasleft();
    }

    function _checkNote(
        Opening calldata o,
        uint256[DEPTH] calldata siblings,
        Keys calldata k
    ) private view {
        if (o.core[2] != 0) revert RuleNoteRefused();
        if (
            NoteLib.owner(k.ak[0], k.ak[1], k.nk[0], k.nk[1], k.recovery) !=
            o.core[3]
        ) revert OwnerMismatch();
        if (!KeyCurve.isPrimeOrderPoint(o.core[6], o.cMintY, o.cMintEighth))
            revert NotPrimeOrder();
        uint256 root = _root(
            NoteLib.noteLeaf(NoteLib.noteCore(o.core), o.asset, o.value),
            o.leafIndex,
            siblings
        );
        uint64 at = rootTime[root];
        if (at == 0 || at >= emergencySince)
            revert RootNotBeforeEmergency(root);
    }

    function _spend(
        Opening calldata o,
        uint256 sharedX,
        Keys calldata k,
        Signature calldata sig,
        address recipient
    ) private returns (uint256 nf) {
        uint256[] memory input = new uint256[](3);
        input[0] = sharedX;
        input[1] = o.core[4];
        input[2] = o.leafIndex;
        nf = NoteLib.taggedHash(TAG_NF, input);
        if (spent[nf]) revert AlreadySpent(nf);
        if (!_verifySchnorr(k.ak, sig, exitMessage(nf, recipient)))
            revert BadSignature();
        spent[nf] = true;
    }

    function _root(
        uint256 leaf,
        uint256 leafIndex,
        uint256[DEPTH] calldata siblings
    ) private pure returns (uint256 node) {
        node = leaf;
        for (uint256 i; i < DEPTH; ++i) {
            uint256 sibling = siblings[i];
            if (sibling == 0) continue;
            node = (leafIndex >> i) & 1 == 1
                ? LibPoseidon2Yul.hash_3(sibling, node, i)
                : LibPoseidon2Yul.hash_3(node, sibling, i);
        }
    }

    function _challenge(
        uint256[2] memory r,
        uint256[2] calldata ak,
        uint256 m
    ) private pure returns (uint256) {
        uint256[] memory input = new uint256[](6);
        input[0] = SCHNORR_DOMAIN;
        input[1] = r[0];
        input[2] = r[1];
        input[3] = ak[0];
        input[4] = ak[1];
        input[5] = m;
        return
            (CHALLENGE_OFFSET +
                (NoteLib.taggedHash(0, input) & CHALLENGE_MASK)) % N;
    }

    /// @dev z*G + (N - e)*AK == R, one shared doubling chain.
    function _verifySchnorr(
        uint256[2] calldata ak,
        Signature calldata sig,
        uint256 m
    ) private view returns (bool) {
        if (sig.z == 0 || sig.z >= N) return false;
        if (ak[1] == 0 || !KeyCurve.isOnCurve(ak[0], ak[1])) return false;
        if (sig.r[1] == 0 || !KeyCurve.isOnCurve(sig.r[0], sig.r[1]))
            return false;
        uint256 e = _challenge(sig.r, ak, m);
        return
            _shamirEquals([GX, GY], sig.z, [ak[0], ak[1]], (N - e) % N, sig.r);
    }

    /// @dev `c` must already be known to have prime order.
    function _verifyEquality(
        uint256[2] memory nk,
        uint256[2] memory c,
        EqualityProof calldata e
    ) private view returns (bool) {
        if (e.s == 0 || e.s >= N) return false;
        if (!KeyCurve.isOnCurve(nk[0], nk[1])) return false;
        if (!KeyCurve.isPrimeOrderPoint(e.x[0], e.x[1], e.xEighth))
            return false;
        if (!KeyCurve.isOnCurve(e.a1[0], e.a1[1])) return false;
        if (!KeyCurve.isOnCurve(e.a2[0], e.a2[1])) return false;
        uint256[] memory input = new uint256[](9);
        input[0] = DLEQ_DOMAIN;
        input[1] = nk[0];
        input[2] = c[0];
        input[3] = e.x[0];
        input[4] = e.x[1];
        input[5] = e.a1[0];
        input[6] = e.a1[1];
        input[7] = e.a2[0];
        input[8] = e.a2[1];
        uint256 negC = (N - (NoteLib.taggedHash(0, input) % N)) % N;
        return
            _shamirEquals([GX, GY], e.s, nk, negC, e.a1) &&
            _shamirEquals(c, e.s, e.x, negC, e.a2);
    }

    /// @dev sa*A + sb*B == T for on-curve A, B, T and sa, sb below N.
    function _shamirEquals(
        uint256[2] memory a,
        uint256 sa,
        uint256[2] memory b,
        uint256 sb,
        uint256[2] memory t
    ) private view returns (bool) {
        uint256[9] memory table;
        _setAddend(table, 0, b);
        _setAddend(table, 1, a);
        _setAddend(table, 2, _addAffine(a, b));
        (uint256 x, uint256 y, uint256 z) = _shamir(table, sa, sb);
        return x == mulmod(t[0], z, P) && y == mulmod(t[1], z, P);
    }

    /// @dev An addend (x, y) as the unified addition reads it: (x - y, x + y, 2 * d * x * y).
    function _setAddend(
        uint256[9] memory table,
        uint256 at,
        uint256[2] memory point
    ) private pure {
        table[3 * at] = addmod(point[0], P - point[1], P);
        table[3 * at + 1] = addmod(point[0], point[1], P);
        table[3 * at + 2] = mulmod(
            mulmod(2, KeyCurve.D, P),
            mulmod(point[0], point[1], P),
            P
        );
    }

    /// @dev sa*A + sb*B as (x : y : z) with the addends B, A and A + B in `table`: the doubling and the unified
    ///      addition of KeyCurveNoPrecompile over both scalars at once.
    function _shamir(
        uint256[9] memory table,
        uint256 sa,
        uint256 sb
    ) private pure returns (uint256 x, uint256 y, uint256 z) {
        assembly ("memory-safe") {
            sa := or(shl(4, sa), 8)
            sb := shl(4, sb)
            x := 1
            z := 1
            for {} iszero(eq(sa, shl(255, 1))) {
                sa := shl(1, sa)
                sb := shl(1, sb)
            } {
                let a := mulmod(y, y, P)
                let b := mulmod(x, x, P)
                let h := sub(P, addmod(a, b, P))
                let t := addmod(x, y, P)
                let e := addmod(mulmod(t, t, P), h, P)
                a := addmod(b, sub(P, a), P)
                b := addmod(a, sub(P, mulmod(2, mulmod(z, z, P), P)), P)
                y := mulmod(e, b, P)
                x := mulmod(a, h, P)
                z := mulmod(b, a, P)
                t := or(shl(1, shr(255, sa)), shr(255, sb))
                if t {
                    t := add(table, mul(sub(t, 1), 0x60))
                    a := mulmod(addmod(x, sub(P, y), P), mload(t), P)
                    b := mulmod(addmod(x, y, P), mload(add(t, 0x20)), P)
                    t := mulmod(mulmod(e, h, P), mload(add(t, 0x40)), P)
                    z := addmod(z, z, P)
                    e := addmod(b, sub(P, a), P)
                    h := addmod(b, a, P)
                    a := addmod(z, sub(P, t), P)
                    b := addmod(z, t, P)
                    y := mulmod(e, a, P)
                    x := mulmod(b, h, P)
                    z := mulmod(a, b, P)
                }
            }
        }
    }

    /// @dev The affine addition law; its two denominators 1 - l and 1 + l are never zero on this curve.
    function _addAffine(
        uint256[2] memory a,
        uint256[2] memory b
    ) private view returns (uint256[2] memory sum) {
        uint256 xx = mulmod(a[0], b[0], P);
        uint256 yy = mulmod(a[1], b[1], P);
        uint256 l = mulmod(KeyCurve.D, mulmod(xx, yy, P), P);
        uint256 minus = addmod(1, P - l, P);
        uint256 plus = addmod(1, l, P);
        uint256 inv = _inverse(mulmod(minus, plus, P));
        sum[0] = mulmod(addmod(xx, yy, P), mulmod(inv, plus, P), P);
        sum[1] = mulmod(
            addmod(mulmod(a[1], b[0], P), mulmod(a[0], b[1], P), P),
            mulmod(inv, minus, P),
            P
        );
    }

    function _mulAffine(
        uint256 ax,
        uint256 ay,
        uint256 s
    ) private view returns (uint256, uint256) {
        if (!KeyCurve.isOnCurve(ax, ay)) revert NotOnCurve();
        (uint256 x, uint256 y, uint256 z) = KeyCurve.mulProjective(ax, ay, s);
        uint256 zi = _inverse(z);
        return (mulmod(x, zi, P), mulmod(y, zi, P));
    }

    function _inverse(uint256 v) private view returns (uint256 out) {
        (bool ok, bytes memory ret) = address(0x05).staticcall(
            abi.encode(32, 32, 32, v, P - 2, P)
        );
        require(ok, "modexp");
        out = abi.decode(ret, (uint256));
    }
}
