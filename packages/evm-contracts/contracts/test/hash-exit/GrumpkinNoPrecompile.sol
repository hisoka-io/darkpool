// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

/**
 * @title GrumpkinNoPrecompile
 * @notice Grumpkin (y^2 = x^3 - 17 over BN254 Fr, prime order) scalar multiplication in plain EVM arithmetic
 *         (MULMOD, ADDMOD), with no call to any precompile: no modexp inversion either. The caller supplies the
 *         affine x it expects and the check is X == x * Z^2 in Jacobian coordinates. This is exact arithmetic, never
 *         a hardness assumption: the exit uses it to recompute a value, not to authenticate anyone.
 * @dev Jacobian coordinates with a = 0: dbl-2009-l and madd-2007-bl from the Explicit-Formulas Database
 *      (hyperelliptic.org/EFD/g1p/auto-shortw-jacobian-0.html), the same formulas as the kernel's break-glass bench.
 */
library GrumpkinNoPrecompile {
    uint256 internal constant P =
        0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001;
    uint256 internal constant Q =
        21888242871839275222246405745257275088696311157297823662689037894645226208583;
    uint256 internal constant GX = 1;
    uint256 internal constant GY =
        17631683881184975370165255887551781615748388533673675138860;

    function isOnCurve(uint256 x, uint256 y) internal pure returns (bool) {
        if (x >= P || y >= P) return false;
        return
            mulmod(y, y, P) == addmod(mulmod(mulmod(x, x, P), x, P), P - 17, P);
    }

    /// @notice Whether (s * (ax, ay)).x == expectedX, for an on-curve (ax, ay) and 0 < s < Q.
    function mulHasX(
        uint256 ax,
        uint256 ay,
        uint256 s,
        uint256 expectedX
    ) internal pure returns (bool) {
        if (s == 0 || s >= Q || expectedX >= P) return false;
        if (!isOnCurve(ax, ay)) return false;
        (uint256 x, , uint256 z) = mulJacobian(ax, ay, s);
        if (z == 0) return false;
        return x == mulmod(expectedX, mulmod(z, z, P), P);
    }

    function mulJacobian(
        uint256 ax,
        uint256 ay,
        uint256 s
    ) internal pure returns (uint256 x, uint256 y, uint256 z) {
        for (uint256 i = 256; i > 0; ) {
            unchecked {
                --i;
            }
            (x, y, z) = dbl(x, y, z);
            if ((s >> i) & 1 == 1) (x, y, z) = madd(x, y, z, ax, ay);
        }
    }

    function dbl(
        uint256 x,
        uint256 y,
        uint256 z
    ) internal pure returns (uint256, uint256, uint256) {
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

    function madd(
        uint256 x,
        uint256 y,
        uint256 z,
        uint256 ax,
        uint256 ay
    ) internal pure returns (uint256, uint256, uint256) {
        if (z == 0) return (ax, ay, 1);
        uint256 z1z1 = mulmod(z, z, P);
        uint256 h = addmod(mulmod(ax, z1z1, P), P - x, P);
        uint256 r = mulmod(
            2,
            addmod(mulmod(ay, mulmod(z, z1z1, P), P), P - y, P),
            P
        );
        if (h == 0) {
            if (r == 0) return dbl(x, y, z);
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
}
