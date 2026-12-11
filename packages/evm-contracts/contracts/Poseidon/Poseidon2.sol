// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Field} from "./Field.sol";
import {Poseidon2Lib} from "./Poseidon2Lib.sol";
import {LibPoseidon2Yul} from "./LibPoseidon2Yul.sol";

library Poseidon2 {
    using Field for *;

    function hash_1(Field.Type x) public pure returns (Field.Type) {
        return Poseidon2Lib.hash_1(x);
    }

    function hash_2(
        Field.Type x,
        Field.Type y
    ) public pure returns (Field.Type) {
        return Poseidon2Lib.hash_2(x, y);
    }

    function hash_3(
        Field.Type x,
        Field.Type y,
        Field.Type z
    ) public pure returns (Field.Type) {
        return Poseidon2Lib.hash_3(x, y, z);
    }

    function hash(Field.Type[] memory input) public pure returns (Field.Type) {
        return Poseidon2Lib.hash(input, input.length, false);
    }

    function hash(
        Field.Type[] memory input,
        uint256 std_input_length,
        bool is_variable_length
    ) public pure returns (Field.Type) {
        return Poseidon2Lib.hash(input, std_input_length, is_variable_length);
    }

    /// @notice One permutation of (x, y, z, 3 * 2^64 + tag): the capacity-tagged sponge of NoteLib.taggedHash over
    ///         three inputs. Inputs must be canonical and tag below 2^64, as every caller ensures.
    function hash_3_tagged(
        uint256 tag,
        uint256 x,
        uint256 y,
        uint256 z
    ) public pure returns (uint256 out) {
        (out, , , ) = LibPoseidon2Yul.permutation(x, y, z, (3 << 64) + tag);
    }
}
