// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

/**
 * @title KeyCurveNoPrecompile
 * @notice Arithmetic on the curve the note keys live on, in plain EVM arithmetic (MULMOD, ADDMOD), with no call to
 *         any precompile: no modexp inversion either. The caller supplies the affine x it expects and the check is
 *         X == x * Z in projective coordinates. This is exact arithmetic, never a hardness assumption: the exit uses
 *         it to recompute a value, not to authenticate anyone.
 * @dev The curve is Jubjub, -u^2 + v^2 = 1 + d * u^2 * v^2 over the BLS12-381 scalar field, of order 8 * N with N
 *      prime. A point is (x, y) = (v, u) in the note format's order: x is the coordinate negation keeps, and the
 *      identity is (1, 0). Projective (x : y : z) with the unified addition add-2008-hwcd-3 and the doubling
 *      dbl-2008-hwcd of the Explicit-Formulas Database (hyperelliptic.org/EFD/g1p/auto-twisted-extended-1.html).
 *      a = -1 is a square and d is not, so both are complete: no pair of curve points is an exception. Eight times
 *      any curve point has order N or is the identity, which is how a point is shown to be of prime order.
 */
library KeyCurveNoPrecompile {
    uint256 internal constant P =
        0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001;
    uint256 internal constant N =
        0x0e7db4ea6533afa906673b0101343b00a6682093ccc81082d0970e5ed6f72cb7;
    uint256 internal constant D =
        0x2a9318e74bfa2b48f5fd9207e6bd7fd4292d7f6d37579d2601065fd6d6343eb1;
    uint256 internal constant GX =
        0x1d523cf1ddab1a1793132e78c866c0c33e26ba5cc220fed7cc3f870e59d292aa;
    uint256 internal constant GY =
        0x11dafe5d23e1218086a365b99fbf3d3be72f6afd7d1f72623e6b071492d1122b;

    error ScalarOutOfRange(uint256 s);

    function isOnCurve(uint256 x, uint256 y) internal pure returns (bool) {
        if (x >= P || y >= P) return false;
        uint256 xx = mulmod(x, x, P);
        uint256 yy = mulmod(y, y, P);
        return
            addmod(xx, P - yy, P) ==
            addmod(1, mulmod(D, mulmod(xx, yy, P), P), P);
    }

    /// @notice Whether (x, y) is a point of prime order N: `eighth` is on the curve, 8 * eighth == (x, y) and
    ///         (x, y) is not the identity. Every point of order N has such an eighth, (1/8 mod N) * (x, y).
    function isPrimeOrderPoint(
        uint256 x,
        uint256 y,
        uint256[2] memory eighth
    ) internal pure returns (bool) {
        if (x >= P || y == 0 || y >= P) return false;
        if (!isOnCurve(eighth[0], eighth[1])) return false;
        (uint256 ex, uint256 ey, uint256 ez) = (eighth[0], eighth[1], 1);
        for (uint256 i; i < 3; ++i) (ex, ey, ez) = double(ex, ey, ez);
        return ex == mulmod(x, ez, P) && ey == mulmod(y, ez, P);
    }

    /// @notice Whether (s * (ax, ay)).x == expectedX and the product is not the identity, for 0 <= s < N.
    /// @dev (ax, ay) must have prime order for the answer to depend on s mod N alone: the generator does, and any
    ///      other point goes through isPrimeOrderPoint first. s and N - s then give the same x.
    function mulHasX(
        uint256 ax,
        uint256 ay,
        uint256 s,
        uint256 expectedX
    ) internal pure returns (bool) {
        if (s >= N || expectedX >= P) return false;
        if (!isOnCurve(ax, ay)) return false;
        (uint256 x, uint256 y, uint256 z) = mulProjective(ax, ay, s);
        if (y == 0) return false;
        return x == mulmod(expectedX, z, P);
    }

    /// @notice s * (ax, ay) as (x : y : z), for an on-curve (ax, ay) and s < N. z is never zero.
    function mulProjective(
        uint256 ax,
        uint256 ay,
        uint256 s
    ) internal pure returns (uint256 x, uint256 y, uint256 z) {
        if (s >= N) revert ScalarOutOfRange(s);
        assembly ("memory-safe") {
            // The addend as (ax - ay, ax + ay, 2 * d * ax * ay), and s as its 252 bits above a stop bit.
            let k := mulmod(mulmod(2, D, P), mulmod(ax, ay, P), P)
            let t := addmod(ax, sub(P, ay), P)
            ay := addmod(ax, ay, P)
            ax := t
            s := or(shl(4, s), 8)
            x := 1
            z := 1
            for {} iszero(eq(s, shl(255, 1))) {
                s := shl(1, s)
            } {
                let a := mulmod(y, y, P)
                let b := mulmod(x, x, P)
                let h := sub(P, addmod(a, b, P))
                t := addmod(x, y, P)
                let e := addmod(mulmod(t, t, P), h, P)
                a := addmod(b, sub(P, a), P)
                b := addmod(a, sub(P, mulmod(2, mulmod(z, z, P), P)), P)
                y := mulmod(e, b, P)
                x := mulmod(a, h, P)
                z := mulmod(b, a, P)
                if shr(255, s) {
                    a := mulmod(addmod(x, sub(P, y), P), ax, P)
                    b := mulmod(addmod(x, y, P), ay, P)
                    t := mulmod(mulmod(e, h, P), k, P)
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

    /// @notice 2 * (x : y : z).
    function double(
        uint256 x,
        uint256 y,
        uint256 z
    ) internal pure returns (uint256, uint256, uint256) {
        uint256 a = mulmod(y, y, P);
        uint256 b = mulmod(x, x, P);
        uint256 h = P - addmod(a, b, P);
        uint256 t = addmod(x, y, P);
        uint256 e = addmod(mulmod(t, t, P), h, P);
        a = addmod(b, P - a, P);
        b = addmod(a, P - mulmod(2, mulmod(z, z, P), P), P);
        return (mulmod(a, h, P), mulmod(e, b, P), mulmod(b, a, P));
    }
}
