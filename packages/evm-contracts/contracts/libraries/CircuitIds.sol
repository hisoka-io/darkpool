// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

/// @dev DarkPool's verifier slots. The id is a word of every bound_params_hash, so a proof made for one entrypoint
///      never verifies at another. The pool, its admin library and the verifier registry all read these constants.
uint256 constant CIRCUIT_DEPOSIT = 0;
uint256 constant CIRCUIT_WITHDRAW = 1;
uint256 constant CIRCUIT_TRANSFER = 2;
uint256 constant CIRCUIT_JOIN = 3;
uint256 constant CIRCUIT_SPLIT = 4;
uint256 constant CIRCUIT_POSTING = 5;
uint256 constant CIRCUIT_COUNT = 6;

/// @dev The slot the verifier registry writes, through the same setter as a circuit's verifier, to make a keystore
///      the pool's spend keystore for good. Accepted only after the kernel freeze; never a circuit id.
uint256 constant KEYSTORE_SLOT = type(uint256).max;

/// @dev The circuits funds leave through, as a bit mask over circuit ids: their live verifier is never removed, only
///      suspended inside the shared closure budget or replaced through the governor's delay.
uint256 constant EXIT_CIRCUITS = 1 << CIRCUIT_WITHDRAW;

/// @dev Byte c is the public-input count DarkPool parses for circuit c, which is the count its verifier checks:
///      deposit 12, withdraw 18, transfer 26, join 16, split 22, posting 10.
uint256 constant STATEMENT_LENGTHS = 12 |
    (18 << 8) |
    (26 << 16) |
    (16 << 24) |
    (22 << 32) |
    (10 << 40);

/// @dev Byte c is the statement word that keys a relayer fee's pairing with an action of circuit c: a deposit's output
///      leaf (word 3), a posting's core (word 3), otherwise the first input nullifier (withdraw word 8; transfer, join
///      and split word 6).
uint256 constant PAIRING_KEY_WORDS = 3 |
    (8 << 8) |
    (6 << 16) |
    (6 << 24) |
    (6 << 32) |
    (3 << 40);

/// @dev Words per settlement-module output note: leaf, eph_pub.x, 5-word ciphertext.
uint256 constant MODULE_OUTPUT_WORDS = 7;

function isExitCircuit(uint256 circuitId) pure returns (bool) {
    return circuitId < CIRCUIT_COUNT && (EXIT_CIRCUITS >> circuitId) & 1 == 1;
}

function statementLength(uint256 circuitId) pure returns (uint256) {
    return (STATEMENT_LENGTHS >> (8 * circuitId)) & 0xff;
}

function pairingKeyWord(uint256 circuitId) pure returns (uint256) {
    return (PAIRING_KEY_WORDS >> (8 * circuitId)) & 0xff;
}

/// @dev The bound hash id of the Kage settle statement. Module statement ids start at 32, past every per-circuit table
///      of the pool (one byte per circuit in a word), so a module's bound hash never names a pool circuit.
uint256 constant CIRCUIT_SWAP_SETTLE = 32;

/// @dev A settlement module's statement length. Every spent note carries its own spend context, so party p of k opens
///      the spend words of every spend statement: [0..5] bound_params_hash, time word, ks_root, hook_root and the
///      compliance key for the first party, then (bound_params_hash, time word, ks_root, hook_root) for each other
///      party; then `extraCount` module words; the k nullifiers; the root; `outputCount` output notes.
function moduleStatementLength(
    uint256 nullifierCount,
    uint256 outputCount,
    uint256 extraCount
) pure returns (uint256) {
    return
        3 + 5 * nullifierCount + extraCount + MODULE_OUTPUT_WORDS * outputCount;
}

/// @dev Where party p's spend words start in a module statement: 0 for the first party, which also carries the
///      compliance key at [4,5], then 4 words for each further party.
function moduleContextIndex(uint256 party) pure returns (uint256) {
    return party == 0 ? 0 : 2 + 4 * party;
}
