// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

/// @dev DarkPool's verifier slots. The id is a word of every bound_params_hash, so a proof made for one entrypoint
///      never verifies at another. The pool, its admin library and the verifier registry all read these constants.
uint256 constant CIRCUIT_DEPOSIT = 0;
uint256 constant CIRCUIT_WITHDRAW = 1;
uint256 constant CIRCUIT_TRANSFER = 2;
uint256 constant CIRCUIT_JOIN = 3;
uint256 constant CIRCUIT_SPLIT = 4;
uint256 constant CIRCUIT_COUNT = 5;

/// @dev The circuits funds leave through, as a bit mask over circuit ids: their live verifier is never removed, only
///      suspended inside the shared closure budget or replaced through the governor's delay.
uint256 constant EXIT_CIRCUITS = 1 << CIRCUIT_WITHDRAW;

/// @dev Byte c is the public-input count DarkPool parses for circuit c, which is the count its verifier checks:
///      deposit 12, withdraw 18, transfer 26, join 16, split 22.
uint256 constant STATEMENT_LENGTHS = 12 |
    (18 << 8) |
    (26 << 16) |
    (16 << 24) |
    (22 << 32);

function isExitCircuit(uint256 circuitId) pure returns (bool) {
    return circuitId < CIRCUIT_COUNT && (EXIT_CIRCUITS >> circuitId) & 1 == 1;
}

function statementLength(uint256 circuitId) pure returns (uint256) {
    return (STATEMENT_LENGTHS >> (8 * circuitId)) & 0xff;
}
