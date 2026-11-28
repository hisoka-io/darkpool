// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

import {Poseidon2} from "../Poseidon/Poseidon2.sol";
import {Field} from "../Poseidon/Field.sol";

/**
 * @title BreakGlassCostHarness
 * @notice Gas bench only, never deployed: what a proof-free exit of one note costs on chain with today's note format.
 *         It recomputes the leaf (Poseidon2 over the 8 plaintext fields), walks the depth-32 LeanIMT path the way
 *         `lean_imt_inclusion_proof` does, derives the nullifier Poseidon2(psi, leaf_index) and the owner
 *         Poseidon2(pk), and checks a Schnorr signature s*G == R + c*A over BabyJubJub, with
 *         c = Poseidon2(R, A, nullifier, recipient, chainid) mod the subgroup order.
 * @dev Point arithmetic is twisted Edwards in extended coordinates (Hisil, Wong, Carter, Dawson, "Twisted Edwards
 *      Curves Revisited", ASIACRYPT 2008, eprint 2008/522: add-2008-hwcd and dbl-2008-hwcd for general a).
 */
contract BreakGlassCostHarness {
    uint256 private constant P =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;
    uint256 private constant SUBORDER =
        2736030358979909402780800718157159386076813972158567259200215660948447373041;
    uint256 private constant A_COEF = 168700;
    uint256 private constant D_COEF = 168696;
    uint256 private constant GX =
        5299619240641551281634865583518297030282874472190772894086521144482721001553;
    uint256 private constant GY =
        16950150798460657717958625567821834550301663161624707787222815936182638968203;
    uint32 private constant DEPTH = 32;

    struct Ext {
        uint256 x;
        uint256 y;
        uint256 t;
        uint256 z;
    }

    mapping(bytes32 => bool) public knownRoot;
    mapping(bytes32 => bool) public spent;

    function setKnownRoot(bytes32 root) external {
        knownRoot[root] = true;
    }

    /// @notice The full on-chain check of one break-glass exit, nullifier write included.
    function exit(
        uint256[8] calldata note,
        uint256 leafIndex,
        uint256[DEPTH] calldata siblings,
        uint256[2] calldata pk,
        uint256[2] calldata r,
        uint256 s,
        address recipient
    ) external returns (bytes32 nullifier) {
        require(
            Field.Type.unwrap(
                Poseidon2.hash_2(Field.Type.wrap(pk[0]), Field.Type.wrap(pk[1]))
            ) == note[5],
            "owner"
        );
        uint256 leaf = _leaf(note);
        require(knownRoot[bytes32(_root(leaf, leafIndex, siblings))], "root");
        nullifier = bytes32(
            Field.Type.unwrap(
                Poseidon2.hash_2(
                    Field.Type.wrap(note[6]),
                    Field.Type.wrap(leafIndex)
                )
            )
        );
        require(!spent[nullifier], "spent");
        require(
            _verify(pk, r, s, _challenge(r, pk, nullifier, recipient)),
            "signature"
        );
        spent[nullifier] = true;
    }

    /// @notice s*G == R + c*A, compared projectively.
    function verifySchnorr(
        uint256[2] calldata pk,
        uint256[2] calldata r,
        uint256 s,
        uint256 c
    ) external pure returns (bool) {
        return _verify(pk, r, s, c);
    }

    /// @notice k*(x, y) in affine coordinates, for the parity check against the TS reference.
    function scalarMul(
        uint256 x,
        uint256 y,
        uint256 k
    ) external view returns (uint256, uint256) {
        Ext memory q = _mul(_ext(x, y), k);
        uint256 zi = _inverse(q.z);
        return (mulmod(q.x, zi, P), mulmod(q.y, zi, P));
    }

    function _leaf(uint256[8] calldata note) private pure returns (uint256) {
        Field.Type[] memory f = new Field.Type[](8);
        for (uint256 i; i < 8; ++i) f[i] = Field.Type.wrap(note[i]);
        return Field.Type.unwrap(Poseidon2.hash(f));
    }

    function _root(
        uint256 leaf,
        uint256 leafIndex,
        uint256[DEPTH] calldata siblings
    ) private pure returns (uint256 node) {
        node = leaf;
        for (uint256 i; i < DEPTH; ++i) {
            uint256 sibling = siblings[i];
            bool right = (leafIndex >> i) & 1 == 1;
            if (sibling == 0) {
                require(!right, "non-canonical index");
                continue;
            }
            (uint256 l, uint256 rr) = right ? (sibling, node) : (node, sibling);
            node = Field.Type.unwrap(
                Poseidon2.hash_3(
                    Field.Type.wrap(l),
                    Field.Type.wrap(rr),
                    Field.Type.wrap(i)
                )
            );
        }
    }

    function _challenge(
        uint256[2] calldata r,
        uint256[2] calldata pk,
        bytes32 nullifier,
        address recipient
    ) private view returns (uint256) {
        Field.Type[] memory f = new Field.Type[](7);
        f[0] = Field.Type.wrap(r[0]);
        f[1] = Field.Type.wrap(r[1]);
        f[2] = Field.Type.wrap(pk[0]);
        f[3] = Field.Type.wrap(pk[1]);
        f[4] = Field.Type.wrap(uint256(nullifier));
        f[5] = Field.Type.wrap(uint256(uint160(recipient)));
        f[6] = Field.Type.wrap(block.chainid);
        return Field.Type.unwrap(Poseidon2.hash(f)) % SUBORDER;
    }

    function _verify(
        uint256[2] calldata pk,
        uint256[2] calldata r,
        uint256 s,
        uint256 c
    ) private pure returns (bool) {
        if (s >= SUBORDER) return false;
        Ext memory lhs = _mul(_ext(GX, GY), s);
        Ext memory rhs = _mul(_ext(pk[0], pk[1]), c);
        _addTo(rhs, _ext(r[0], r[1]));
        return
            mulmod(lhs.x, rhs.z, P) == mulmod(rhs.x, lhs.z, P) &&
            mulmod(lhs.y, rhs.z, P) == mulmod(rhs.y, lhs.z, P);
    }

    function _ext(uint256 x, uint256 y) private pure returns (Ext memory) {
        return Ext(x, y, mulmod(x, y, P), 1);
    }

    function _mul(
        Ext memory base,
        uint256 k
    ) private pure returns (Ext memory acc) {
        acc = Ext(0, 1, 0, 1);
        for (uint256 i = 256; i > 0; ) {
            unchecked {
                --i;
            }
            _double(acc);
            if ((k >> i) & 1 == 1) _addTo(acc, base);
        }
    }

    function _addTo(Ext memory p, Ext memory q) private pure {
        uint256 a = mulmod(p.x, q.x, P);
        uint256 b = mulmod(p.y, q.y, P);
        uint256 c = mulmod(mulmod(p.t, D_COEF, P), q.t, P);
        uint256 d = mulmod(p.z, q.z, P);
        uint256 e = addmod(
            mulmod(addmod(p.x, p.y, P), addmod(q.x, q.y, P), P),
            P - addmod(a, b, P),
            P
        );
        uint256 f = addmod(d, P - c, P);
        uint256 g = addmod(d, c, P);
        uint256 h = addmod(b, P - mulmod(A_COEF, a, P), P);
        p.x = mulmod(e, f, P);
        p.y = mulmod(g, h, P);
        p.t = mulmod(e, h, P);
        p.z = mulmod(f, g, P);
    }

    function _double(Ext memory p) private pure {
        uint256 a = mulmod(p.x, p.x, P);
        uint256 b = mulmod(p.y, p.y, P);
        uint256 c = mulmod(2, mulmod(p.z, p.z, P), P);
        uint256 d = mulmod(A_COEF, a, P);
        uint256 xy = addmod(p.x, p.y, P);
        uint256 e = addmod(mulmod(xy, xy, P), P - addmod(a, b, P), P);
        uint256 g = addmod(d, b, P);
        uint256 f = addmod(g, P - c, P);
        uint256 h = addmod(d, P - b, P);
        p.x = mulmod(e, f, P);
        p.y = mulmod(g, h, P);
        p.t = mulmod(e, h, P);
        p.z = mulmod(f, g, P);
    }

    function _inverse(uint256 v) private view returns (uint256 out) {
        bytes memory input = abi.encode(32, 32, 32, v, P - 2, P);
        (bool ok, bytes memory ret) = address(0x05).staticcall(input);
        require(ok, "modexp");
        out = abi.decode(ret, (uint256));
    }
}
