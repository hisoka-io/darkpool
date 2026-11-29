// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

import {Field} from "../Poseidon/Field.sol";

/// @title BabyJubJub
/// @notice Point validation for the BabyJubJub keys DarkPool accepts from calldata.
library BabyJubJub {
    /// @dev BabyJubJub twisted Edwards params a*x^2 + y^2 == 1 + d*x^2*y^2 over BN254 Fr
    /// (noir-edwards v0.2.5 src/bjj.nr).
    uint256 private constant BJJ_A = 168700;
    uint256 private constant BJJ_D = 168696;
    uint256 private constant BN254_FR = Field.PRIME;

    /// @dev On-curve + non-identity + coord-range, NOT a subgroup check (no BJJ scalar-mul lib in-repo); the
    /// circuit's assert_valid_compliance_pk (shared/src/mint.nr) is the backstop, so a bad key gets no notes.
    function isValidPoint(uint256 x, uint256 y) internal pure returns (bool) {
        if (x >= BN254_FR || y >= BN254_FR) return false;
        if (x == 0 && y == 1) return false;
        uint256 x2 = mulmod(x, x, BN254_FR);
        uint256 y2 = mulmod(y, y, BN254_FR);
        uint256 lhs = addmod(mulmod(BJJ_A, x2, BN254_FR), y2, BN254_FR);
        uint256 rhs = addmod(
            1,
            mulmod(mulmod(BJJ_D, x2, BN254_FR), y2, BN254_FR),
            BN254_FR
        );
        return lhs == rhs;
    }
}
