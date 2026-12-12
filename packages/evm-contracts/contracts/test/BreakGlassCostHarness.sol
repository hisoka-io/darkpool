// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

import {NoteLib} from "../libraries/NoteLib.sol";
import {LibPoseidon2Yul} from "../Poseidon/LibPoseidon2Yul.sol";
import {Poseidon2} from "../Poseidon/Poseidon2.sol";
import {Field} from "../Poseidon/Field.sol";

/**
 * @title BreakGlassCostHarness
 * @notice Gas bench only, never deployed: what a proof-free exit of one key-owned note costs on chain with the note
 *         format of docs/design/note-format.md. It recomputes core and leaf, walks the depth-32 lean path against a
 *         root saved before the emergency, checks the owner H_OWNER(AK.x, NK.x, R), derives the nullifier
 *         H_NF((w*C_mint).x, psi, leaf_index) and checks a Grumpkin Schnorr signature by AK over the exit. The
 *         nullifier scalar is either revealed (`exit`: w*G must name NK) or kept hidden behind a Chaum-Pedersen
 *         proof that log_G(NK) == log_C(X) (`exitHidden`).
 * @dev Grumpkin: y^2 = x^3 - 17 over BN254 Fr, prime order Q = BN254 Fq, generator (1, sqrt(-16)). Jacobian
 *      coordinates with a = 0: dbl-2009-l and madd-2007-bl from the Explicit-Formulas Database
 *      (hyperelliptic.org/EFD/g1p/auto-shortw-jacobian-0.html). Schnorr challenge as FROST-GRUMPKIN-POSEIDON2-v1:
 *      e = Poseidon2(domain, R.x, R.y, AK.x, AK.y, m), z*G == R + e*AK. The signed message and the Chaum-Pedersen
 *      challenge here are bench shapes, not a fixed format.
 */
contract BreakGlassCostHarness {
    uint256 private constant P = NoteLib.FR;
    uint256 private constant Q =
        21888242871839275222246405745257275088696311157297823662689037894645226208583;
    uint256 private constant GX = 1;
    uint256 private constant GY =
        17631683881184975370165255887551781615748388533673675138860;
    uint256 private constant SCHNORR_DOMAIN =
        0x1aed2865f0df5d7c4317dd156de4b3a2a106b6068226a33f8a762d135fd0e932;
    uint256 private constant TAG_NF = 0xf70de79c250c01e8;
    uint256 private constant DLEQ_DOMAIN =
        uint256(keccak256("hisoka.howl.breakglass.dleq")) % NoteLib.FR;
    uint256 private constant DEPTH = 32;

    error NotOnCurve();
    error DegenerateSum();
    error RootNotBeforeEmergency(uint256 root);
    error OwnerMismatch();
    error RuleNoteRefused();
    error ScalarNotForKey();
    error BadSignature();
    error BadEqualityProof();
    error AlreadySpent(uint256 nullifier);

    struct Opening {
        uint256[7] core;
        uint256 asset;
        uint256 value;
        uint256 leafIndex;
        uint256 cMintY;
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

    /// @dev log_G(NK) == log_C(X): s*G == A1 + c*NK and s*C == A2 + c*X.
    struct EqualityProof {
        uint256[2] x;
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
        (uint256 nkX, ) = _mulAffine(GX, GY, w);
        if (nkX != k.nk[0]) revert ScalarNotForKey();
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

    /// @notice k*(x, y) in affine coordinates, for parity against the wallet's Grumpkin code.
    function scalarMul(
        uint256 x,
        uint256 y,
        uint256 s
    ) external view returns (uint256, uint256) {
        return _mulAffine(x, y, s);
    }

    function verifySchnorr(
        uint256[2] calldata ak,
        Signature calldata sig,
        uint256 m
    ) external view returns (bool) {
        return _verifySchnorr(ak, sig, m);
    }

    function verifyEquality(
        uint256[2] calldata nk,
        uint256[2] calldata c,
        EqualityProof calldata e
    ) external view returns (bool) {
        return _verifyEquality(nk, c, e);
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
        if (!NoteLib.isOnGrumpkin(o.core[6], o.cMintY)) revert NotOnCurve();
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
        return NoteLib.taggedHash(0, input);
    }

    /// @dev z*G + (Q - e)*AK == R, one shared doubling chain.
    function _verifySchnorr(
        uint256[2] calldata ak,
        Signature calldata sig,
        uint256 m
    ) private view returns (bool) {
        if (sig.z == 0 || sig.z >= P) return false;
        if (!NoteLib.isOnGrumpkin(ak[0], ak[1])) return false;
        if (!NoteLib.isOnGrumpkin(sig.r[0], sig.r[1])) return false;
        uint256 e = _challenge(sig.r, ak, m);
        return
            _shamirEquals([GX, GY], sig.z, [ak[0], ak[1]], Q - (e % Q), sig.r);
    }

    function _verifyEquality(
        uint256[2] memory nk,
        uint256[2] memory c,
        EqualityProof calldata e
    ) private view returns (bool) {
        if (e.s == 0 || e.s >= Q) return false;
        if (!NoteLib.isOnGrumpkin(nk[0], nk[1])) return false;
        if (!NoteLib.isOnGrumpkin(e.x[0], e.x[1])) return false;
        if (!NoteLib.isOnGrumpkin(e.a1[0], e.a1[1])) return false;
        if (!NoteLib.isOnGrumpkin(e.a2[0], e.a2[1])) return false;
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
        uint256 negC = Q - (NoteLib.taggedHash(0, input) % Q);
        return
            _shamirEquals([GX, GY], e.s, nk, negC, e.a1) &&
            _shamirEquals(c, e.s, e.x, negC, e.a2);
    }

    /// @dev a*A + b*B == T for affine A, B, T.
    function _shamirEquals(
        uint256[2] memory a,
        uint256 sa,
        uint256[2] memory b,
        uint256 sb,
        uint256[2] memory t
    ) private view returns (bool) {
        uint256[6] memory table = _shamirTable(a, b);
        uint256 x;
        uint256 y;
        uint256 z;
        for (uint256 i = 256; i > 0; ) {
            unchecked {
                --i;
            }
            (x, y, z) = _dbl(x, y, z);
            uint256 bits = (((sa >> i) & 1) << 1) | ((sb >> i) & 1);
            if (bits != 0) {
                uint256 at = bits == 2 ? 0 : (bits == 1 ? 2 : 4);
                (x, y, z) = _madd(x, y, z, table[at], table[at + 1]);
            }
        }
        if (z == 0) return false;
        uint256 zz = mulmod(z, z, P);
        return
            x == mulmod(t[0], zz, P) && y == mulmod(t[1], mulmod(zz, z, P), P);
    }

    /// @dev [A, B, A + B] in affine coordinates.
    function _shamirTable(
        uint256[2] memory a,
        uint256[2] memory b
    ) private view returns (uint256[6] memory table) {
        (uint256 sx, uint256 sy, uint256 sz) = _madd(a[0], a[1], 1, b[0], b[1]);
        if (sz == 0) revert DegenerateSum();
        (sx, sy) = _toAffine(sx, sy, sz);
        table = [a[0], a[1], b[0], b[1], sx, sy];
    }

    function _mulAffine(
        uint256 ax,
        uint256 ay,
        uint256 s
    ) private view returns (uint256, uint256) {
        if (!NoteLib.isOnGrumpkin(ax, ay)) revert NotOnCurve();
        uint256 x;
        uint256 y;
        uint256 z;
        for (uint256 i = 256; i > 0; ) {
            unchecked {
                --i;
            }
            (x, y, z) = _dbl(x, y, z);
            if ((s >> i) & 1 == 1) (x, y, z) = _madd(x, y, z, ax, ay);
        }
        if (z == 0) return (0, 0);
        return _toAffine(x, y, z);
    }

    function _dbl(
        uint256 x,
        uint256 y,
        uint256 z
    ) private pure returns (uint256, uint256, uint256) {
        if (z == 0) return (0, 0, 0);
        z = mulmod(2, mulmod(y, z, P), P);
        uint256 a = mulmod(x, x, P);
        uint256 b = mulmod(y, y, P);
        uint256 c = mulmod(b, b, P);
        b = addmod(x, b, P);
        uint256 d = mulmod(
            2,
            addmod(mulmod(b, b, P), P - addmod(a, c, P), P),
            P
        );
        a = mulmod(3, a, P);
        x = addmod(mulmod(a, a, P), P - mulmod(2, d, P), P);
        y = addmod(mulmod(a, addmod(d, P - x, P), P), P - mulmod(8, c, P), P);
        return (x, y, z);
    }

    function _madd(
        uint256 x,
        uint256 y,
        uint256 z,
        uint256 ax,
        uint256 ay
    ) private pure returns (uint256, uint256, uint256) {
        if (z == 0) return (ax, ay, 1);
        uint256 z1z1 = mulmod(z, z, P);
        uint256 h = addmod(mulmod(ax, z1z1, P), P - x, P);
        uint256 r = mulmod(
            2,
            addmod(mulmod(ay, mulmod(z, z1z1, P), P), P - y, P),
            P
        );
        if (h == 0) {
            if (r == 0) return _dbl(x, y, z);
            return (0, 0, 0);
        }
        uint256 hh = mulmod(h, h, P);
        ay = mulmod(4, hh, P);
        ax = mulmod(x, ay, P);
        ay = mulmod(h, ay, P);
        uint256 x3 = addmod(
            mulmod(r, r, P),
            P - addmod(ay, mulmod(2, ax, P), P),
            P
        );
        y = addmod(
            mulmod(r, addmod(ax, P - x3, P), P),
            P - mulmod(2, mulmod(y, ay, P), P),
            P
        );
        h = addmod(z, h, P);
        z = addmod(mulmod(h, h, P), P - addmod(z1z1, hh, P), P);
        return (x3, y, z);
    }

    function _toAffine(
        uint256 x,
        uint256 y,
        uint256 z
    ) private view returns (uint256, uint256) {
        uint256 zi = _inverse(z);
        uint256 zi2 = mulmod(zi, zi, P);
        return (mulmod(x, zi2, P), mulmod(y, mulmod(zi2, zi, P), P));
    }

    function _inverse(uint256 v) private view returns (uint256 out) {
        (bool ok, bytes memory ret) = address(0x05).staticcall(
            abi.encode(32, 32, 32, v, P - 2, P)
        );
        require(ok, "modexp");
        out = abi.decode(ret, (uint256));
    }
}
