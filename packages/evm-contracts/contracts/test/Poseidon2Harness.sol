// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

import {Field} from "../Poseidon/Field.sol";
import {Poseidon2Lib} from "../Poseidon/Poseidon2Lib.sol";
import {LibPoseidon2Yul} from "../Poseidon/LibPoseidon2Yul.sol";

/// Exercises the inlined `Poseidon2Lib` API, the same path DarkPool, MerkleTreeLib and UniswapAdaptor use.
contract Poseidon2Harness {
    function permuteMany(
        uint256[4][] calldata states
    ) external pure returns (uint256[4][] memory out) {
        out = new uint256[4][](states.length);
        for (uint256 i; i < states.length; ++i) {
            (out[i][0], out[i][1], out[i][2], out[i][3]) = LibPoseidon2Yul
                .permutation(
                    states[i][0],
                    states[i][1],
                    states[i][2],
                    states[i][3]
                );
        }
    }

    function hashArray(
        uint256[] calldata input
    ) external pure returns (uint256) {
        Field.Type[] memory f = new Field.Type[](input.length);
        for (uint256 i; i < input.length; ++i) {
            f[i] = Field.Type.wrap(input[i]);
        }
        return Field.Type.unwrap(Poseidon2Lib.hash(f, input.length, false));
    }

    function hashFixed(
        uint256[] calldata input
    ) external pure returns (uint256) {
        Field.Type[] memory f = new Field.Type[](input.length);
        for (uint256 i; i < input.length; ++i) {
            f[i] = Field.Type.wrap(input[i]);
        }
        return Field.Type.unwrap(Poseidon2Lib.hash(f, input.length, false));
    }

    function hashVariable(
        uint256[] calldata input
    ) external pure returns (uint256) {
        Field.Type[] memory f = new Field.Type[](input.length);
        for (uint256 i; i < input.length; ++i) {
            f[i] = Field.Type.wrap(input[i]);
        }
        return Field.Type.unwrap(Poseidon2Lib.hash(f, input.length, true));
    }
}
