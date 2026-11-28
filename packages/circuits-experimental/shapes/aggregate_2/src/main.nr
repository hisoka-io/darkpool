//! Batch-lane data point: one outer proof that two production transfer proofs verify, posting both statements so
//! the pool can check roots, nullifiers and outputs exactly as it does for a direct transfer. The compliance key is
//! posted once and shared by both statements. Proves on native bb only (verify_proof_with_type is not in bb.js).

// hash(transfer VK) for the noir-recursive target, bb 5.3.0. Barretenberg checks hash(vk) == this constant, so a
// prover cannot substitute a key for another circuit; it moves with any change to the transfer circuit.
global TRANSFER_VK_HASH: Field = 0x1643c3f92930eef5bcb9b5346b0d77447b67d8a4711ff5742325617a65f938ab;
// ZK UltraHonk, the same proof type Kage's swap_settle verifies.
global PROOF_TYPE: u32 = 6;
global VK_LEN: u32 = 115;
global PROOF_LEN: u32 = 458;
global STATEMENT_LEN: u32 = 22;
global PI_LEN: u32 = 24;

fn with_compliance_key(cx: Field, cy: Field, statement: [Field; STATEMENT_LEN]) -> [Field; PI_LEN] {
    let mut pi = [cx; PI_LEN];
    pi[1] = cy;
    for i in 0..STATEMENT_LEN {
        pi[i + 2] = statement[i];
    }
    pi
}

fn main(
    compliance_pubkey_x: pub Field,
    compliance_pubkey_y: pub Field,
    verification_key: [Field; VK_LEN],
    proof_a: [Field; PROOF_LEN],
    statement_a: pub [Field; STATEMENT_LEN],
    proof_b: [Field; PROOF_LEN],
    statement_b: pub [Field; STATEMENT_LEN],
) {
    std::verify_proof_with_type(
        verification_key,
        proof_a,
        with_compliance_key(compliance_pubkey_x, compliance_pubkey_y, statement_a),
        TRANSFER_VK_HASH,
        PROOF_TYPE,
    );
    std::verify_proof_with_type(
        verification_key,
        proof_b,
        with_compliance_key(compliance_pubkey_x, compliance_pubkey_y, statement_b),
        TRANSFER_VK_HASH,
        PROOF_TYPE,
    );
}

#[test]
fn test_statement_layout_puts_the_compliance_key_first() {
    let mut statement = [0; STATEMENT_LEN];
    for i in 0..STATEMENT_LEN {
        statement[i] = 100 + i as Field;
    }
    let pi = with_compliance_key(7, 8, statement);
    assert(pi[0] == 7);
    assert(pi[1] == 8);
    assert(pi[2] == 100);
    assert(pi[PI_LEN - 1] == 100 + (STATEMENT_LEN - 1) as Field);
}
