// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

/**
 * @title WotsKeccak
 * @notice WOTS+ public-key recovery with n = 32 bytes, w = 16 (lg_w = 4), len1 = 64, len2 = 3, len = 67, following the
 *         chain, base-w and checksum steps of FIPS 205 (SLH-DSA) section 5 and RFC 8391 section 3.1, instantiated with
 *         keccak256 as the tweakable hash: F(seed, adrs, x) = keccak256(seed || adrs || x) with
 *         adrs = key * 2^16 + chain * 2^8 + step, and T_len(seed, tops) = keccak256(seed || PK_ADRS + key * 2^40 ||
 *         tops[0..66]). `key` separates the one-time keys of one address.
 * @dev Pure EVM: KECCAK256 and memory only, no call of any kind.
 */
library WotsKeccak {
    uint256 internal constant LEN = 67;
    uint256 internal constant PK_ADRS = 0x0100000000;

    /// @notice The WOTS+ public key that `sig` over `digest` recovers, under public seed `seed`.
    function publicKey(
        bytes32 seed,
        uint256 key,
        bytes32 digest,
        bytes32[] calldata sig
    ) internal pure returns (bytes32 pk) {
        assembly {
            let base := mload(0x40)
            let pkIn := add(base, 0x60)
            mstore(base, seed)
            mstore(pkIn, seed)
            mstore(add(pkIn, 0x20), or(PK_ADRS, shl(40, key)))
            let tops := add(pkIn, 0x40)
            let csum := 0
            for {
                let i := 0
            } lt(i, LEN) {
                i := add(i, 1)
            } {
                let d
                switch lt(i, 64)
                case 1 {
                    d := and(shr(sub(252, shl(2, i)), digest), 0xf)
                    csum := add(csum, sub(15, d))
                }
                default {
                    d := and(
                        shr(sub(12, shl(2, sub(i, 64))), shl(4, csum)),
                        0xf
                    )
                }
                let x := calldataload(add(sig.offset, shl(5, i)))
                for {
                    let j := d
                } lt(j, 15) {
                    j := add(j, 1)
                } {
                    mstore(add(base, 0x20), or(shl(16, key), or(shl(8, i), j)))
                    mstore(add(base, 0x40), x)
                    x := keccak256(base, 0x60)
                }
                mstore(add(tops, shl(5, i)), x)
            }
            pk := keccak256(pkIn, add(0x40, shl(5, LEN)))
        }
    }

    /// @notice The base-16 message digits and checksum digits FIPS 205 signs, for wallets and tests.
    function digits(
        bytes32 digest
    ) internal pure returns (uint8[LEN] memory out) {
        uint256 csum;
        for (uint256 i; i < 64; ++i) {
            uint256 d = (uint256(digest) >> (252 - 4 * i)) & 0xf;
            out[i] = uint8(d);
            csum += 15 - d;
        }
        csum <<= 4;
        for (uint256 i; i < 3; ++i)
            out[64 + i] = uint8((csum >> (12 - 4 * i)) & 0xf);
    }

    function chainStep(
        bytes32 seed,
        uint256 key,
        uint256 chain,
        uint256 step,
        bytes32 x
    ) internal pure returns (bytes32) {
        return
            keccak256(abi.encode(seed, (key << 16) | (chain << 8) | step, x));
    }
}
