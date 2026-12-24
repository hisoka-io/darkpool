// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

/// @dev DarkPool's verifier slots. The id is a word of every bound_params_hash, so a proof made for one entrypoint
///      never verifies at another. The pool, its admin library and the verifier registry all read these constants.
uint256 constant CIRCUIT_DEPOSIT = 0;
uint256 constant CIRCUIT_WITHDRAW = 1;
uint256 constant CIRCUIT_TRANSFER = 2;
uint256 constant CIRCUIT_JOIN = 3;
uint256 constant CIRCUIT_SPLIT = 4;
/// @dev The public payer posting circuit: a payee's proof over an escrow's terms, which completes its partial note.
uint256 constant CIRCUIT_POSTING = 5;
/// @dev The second proof a booked exit needs while the second-proof gate is live: a verifier in another proof system
///      over one word, `keccak256(abi.encode(circuitId, publicInputs)) mod p` of the exit it backs. Never an exit
///      circuit: its slot gates outflow above the instant budget, and an empty slot requires nothing.
uint256 constant CIRCUIT_DUAL_PROOF = 6;
/// @dev The verifier of the compliance_key statement [x, y]: the pool asks it when a compliance key is seeded or
///      rotated, and no entrypoint takes its id, so no bound hash names it. Its slot is filled at initialize and its
///      live verifier is never removed or suspended: no instant power reaches it. Only the governor's delayed
///      replacement changes it, and nothing does once the kernel is frozen.
uint256 constant CIRCUIT_COMPLIANCE_KEY = 7;

/// @dev A family's rule id is its plain id with this bit set. A rule verifier proves its family's statement exactly
///      (same length, same words), and opens or mints notes whose rule slot is non-zero. Every rule id starts held
///      shut; a new kind ships as a replacement at the same id that opens every kind the old verifier opened.
uint256 constant RULE_BIT = 8;
uint256 constant CIRCUIT_RULE_DEPOSIT = CIRCUIT_DEPOSIT | RULE_BIT;
uint256 constant CIRCUIT_RULE_WITHDRAW = CIRCUIT_WITHDRAW | RULE_BIT;
uint256 constant CIRCUIT_RULE_TRANSFER = CIRCUIT_TRANSFER | RULE_BIT;
uint256 constant CIRCUIT_RULE_JOIN = CIRCUIT_JOIN | RULE_BIT;
uint256 constant CIRCUIT_RULE_SPLIT = CIRCUIT_SPLIT | RULE_BIT;
/// @dev Reserved for rule notes funded by a public payer; no statement length until a rule posting circuit and its
///      dispatch in the posting path exist.
uint256 constant CIRCUIT_RULE_POSTING = CIRCUIT_POSTING | RULE_BIT;

/// @dev The id space. Every id is below 16, so the pool's 16-bit suspension mask holds any exit id, and no id is ever
///      added after the kernel freeze: a circuit is an id below this with a non-zero statement length.
uint256 constant CIRCUIT_COUNT = 16;

/// @dev The slot the verifier registry writes, through the same setter as a circuit's verifier, to make a keystore
///      the pool's spend keystore for good. Accepted only after the kernel freeze; never a circuit id.
uint256 constant KEYSTORE_SLOT = type(uint256).max;

/// @dev The circuits funds leave through, as a bit mask over circuit ids: their live verifier is never removed, only
///      suspended inside the shared closure budget or replaced through the governor's delay. The rule withdraw is the
///      exit of every rule note; a suspension of the plain withdraw holds it too, inside the same closure budget.
uint256 constant EXIT_CIRCUITS = (1 << CIRCUIT_WITHDRAW) |
    (1 << CIRCUIT_RULE_WITHDRAW);

/// @dev Circuit ids no generated verifier fills at deployment, as a bit mask: governance installs a second proof
///      system's verifier there through the registry, and until then the slot stays empty.
uint256 constant EMPTY_AT_GENESIS = 1 << CIRCUIT_DUAL_PROOF;

/// @dev Byte c is the public-input count DarkPool parses for circuit c, which is the count its verifier checks:
///      deposit 12, withdraw 18, transfer 26, join 16, split 22, posting 10, the second proof 1, the compliance key
///      proof 2, and the family's length for each rule id except rule posting. 0 = not a circuit.
uint256 constant STATEMENT_LENGTHS = 12 |
    (18 << 8) |
    (26 << 16) |
    (16 << 24) |
    (22 << 32) |
    (10 << 40) |
    (1 << 48) |
    (2 << 56) |
    (12 << 64) |
    (18 << 72) |
    (26 << 80) |
    (16 << 88) |
    (22 << 96);

/// @dev Byte c is the statement word that keys a relayer fee's pairing with an action of circuit c: a deposit's output
///      leaf (word 3), otherwise the first input nullifier (withdraw word 8; transfer, join and split word 6). A
///      posting's byte is 0: its statement carries no leaf, and a completion pairs by the leaf it inserts.
uint256 constant PAIRING_KEY_WORDS = 3 |
    (8 << 8) |
    (6 << 16) |
    (6 << 24) |
    (6 << 32) |
    (3 << 64) |
    (8 << 72) |
    (6 << 80) |
    (6 << 88) |
    (6 << 96);

/// @dev Byte c is circuit c's proof-time window in minutes, 0 for none beyond the keystore's. A circuit with a window
///      takes a spend only when its proof time is not after the block and at most that many minutes before it, so a
///      rule's "before T" branch reads a time within the window of the block and its "after T" branch never opens
///      early. Plain circuits keep the keystore window alone; a deposit statement carries no time.
uint256 constant PROOF_WINDOW_MINUTES = (15 << 72) |
    (15 << 80) |
    (15 << 88) |
    (15 << 96);

/// @dev Words per settlement-module output note: leaf, eph_pub.x, 5-word ciphertext.
uint256 constant MODULE_OUTPUT_WORDS = 7;

function isCircuit(uint256 circuitId) pure returns (bool) {
    return circuitId < CIRCUIT_COUNT && statementLength(circuitId) != 0;
}

function isExitCircuit(uint256 circuitId) pure returns (bool) {
    return circuitId < CIRCUIT_COUNT && (EXIT_CIRCUITS >> circuitId) & 1 == 1;
}

/// @dev The slots the security council may suspend inside the shared closure episode: the exit circuits, and the
///      second proof, whose suspension holds only outflow above the instant budget.
function isSuspendable(uint256 circuitId) pure returns (bool) {
    return isExitCircuit(circuitId) || circuitId == CIRCUIT_DUAL_PROOF;
}

function statementLength(uint256 circuitId) pure returns (uint256) {
    return (STATEMENT_LENGTHS >> (8 * circuitId)) & 0xff;
}

function pairingKeyWord(uint256 circuitId) pure returns (uint256) {
    return (PAIRING_KEY_WORDS >> (8 * circuitId)) & 0xff;
}

function proofWindow(uint256 circuitId) pure returns (uint256) {
    return ((PROOF_WINDOW_MINUTES >> (8 * circuitId)) & 0xff) * 1 minutes;
}

/// @dev The bound hash id of the Kage side statement. Module statement ids start at 32, past every per-circuit table
///      of the pool (one byte per circuit in a word), so a module's bound hash never names a pool circuit.
uint256 constant CIRCUIT_SWAP_SETTLE = 32;

/// @dev One side of a pair settlement (DarkPool.settlePair): [0..5] the spend words of every spend statement;
///      [6] nullifier; [7] root; [8] give leg; [9] want leg; [10] partner; [11] fee tag; [12] fee cek_wrap;
///      [13..33] the change, received and fee notes, MODULE_OUTPUT_WORDS each. A side alone spends one asset and mints
///      another, so the pool takes this statement only as one of two whose legs cross. No circuit's and no one-proof
///      module's statement has this length.
uint256 constant PAIR_SIDE_WORDS = 34;
uint256 constant PAIR_NULLIFIER = 6;
uint256 constant PAIR_ROOT = 7;
uint256 constant PAIR_GIVE = 8;
uint256 constant PAIR_WANT = 9;
uint256 constant PAIR_PARTNER = 10;
uint256 constant PAIR_NOTES = 13;
uint8 constant PAIR_NULLIFIERS = 2;
uint8 constant PAIR_OUTPUTS = 6;
/// @dev The extraCount that registers a module for the pair entry instead of `settle`: its statement is the side
///      statement above, twice, and its layout is (PAIR_NULLIFIERS, PAIR_OUTPUTS, PAIR_MODULE).
uint8 constant PAIR_MODULE = type(uint8).max;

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
