//! The circle check alone (opening plus one recursive policy verification), to price it apart from the spend.

use ::circle_lib::{POLICY_PROOF_LEN, POLICY_VK_LEN, verify_circle_policy};

fn main(
    conditions_hash: Field,
    circle_id: Field,
    policy_vk_hash: Field,
    params_hash: Field,
    digest: pub Field,
    verification_key: [Field; POLICY_VK_LEN],
    proof: [Field; POLICY_PROOF_LEN],
) {
    verify_circle_policy(
        conditions_hash,
        circle_id,
        policy_vk_hash,
        params_hash,
        digest,
        verification_key,
        proof,
    );
}
