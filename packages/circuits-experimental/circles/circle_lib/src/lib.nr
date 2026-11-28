//! Private circles: a note whose conditions_hash opens to (circle_id, policy_vk_hash, params_hash) spends only
//! with a proof of that circle's own policy circuit, verified recursively inside one spend circuit whose
//! verification key is the same for every circle.

use poseidon::poseidon2::Poseidon2;

// keccak256("hisoka.cond.v1") % BN254_Fr
pub global COND_DOMAIN: Field = 0x1a594d5d1c613d7dcbd598e964f3d05542da94c5dd7c504b846672f4951f067f;
// keccak256("hisoka.cond.circle.v1") % BN254_Fr
pub global COND_TYPE_CIRCLE: Field =
    0x03e9f78eb442719be5aee95a01afe8273871ea28e10f5e5cffc075b0476fa507; // trufflehog:ignore
// keccak256("hisoka.cond.policy.v1") % BN254_Fr
pub global COND_TYPE_POLICY: Field =
    0x054621dfd89f7806e5580766266828b640bb484da6f6acc81cf7446c5fdd0a58;
// keccak256("hisoka.circle.action.v1") % BN254_Fr
pub global CIRCLE_ACTION_DOMAIN: Field =
    0x1522aeecbc89053db63d096389ed03c82d142af3f6f5f7e835cee76a4251c0ee; // trufflehog:ignore
// keccak256("hisoka.circle.member.v1") % BN254_Fr
pub global MEMBER_DOMAIN: Field =
    0x20953aa33679b4db95af0cac5e33c6f2868e19b58108777c0ce40f7f4d1eb499;
// keccak256("hisoka.circle.payline.v1") % BN254_Fr
pub global PAYLINE_DOMAIN: Field =
    0x11c3681c7b5a20a66a0259e1771756b4083663ace1bed23e2085c2afb0c3c1fa;

// UltraHonk ZK proofs with a Poseidon2 transcript (bb target noir-recursive). VK and proof widths are fixed by the
// flavor, not by the inner circuit, which is what lets one outer key accept every circle's policy circuit.
pub global POLICY_PROOF_TYPE: u32 = 6;
pub global POLICY_VK_LEN: u32 = 115;
pub global POLICY_PROOF_LEN: u32 = 458;
// Every policy circuit exposes exactly [circle_id, params_hash, action_digest], in that order.
pub global POLICY_PI_LEN: u32 = 3;

pub fn circle_conditions(circle_id: Field, policy_vk_hash: Field, params_hash: Field) -> Field {
    let body = Poseidon2::hash([circle_id, policy_vk_hash, params_hash], 3);
    Poseidon2::hash([COND_DOMAIN, COND_TYPE_CIRCLE, body], 3)
}

// The nullifier makes a policy proof single-use; the two leaves pin every output plaintext the policy judged.
pub fn action_digest(nullifier: Field, memo_leaf: Field, change_leaf: Field) -> Field {
    Poseidon2::hash([CIRCLE_ACTION_DOMAIN, nullifier, memo_leaf, change_leaf], 4)
}

pub fn member_leaf(owner: Field) -> Field {
    Poseidon2::hash([MEMBER_DOMAIN, owner], 2)
}

pub fn payline_leaf(owner: Field, value: u128, asset_id: Field) -> Field {
    Poseidon2::hash([PAYLINE_DOMAIN, owner, value as Field, asset_id], 4)
}

pub global ALLOWLIST_DEPTH: u32 = 16;

pub fn policy_conditions(allowlist_root: Field, cap: u128) -> Field {
    let body = Poseidon2::hash([allowlist_root, cap as Field], 2);
    Poseidon2::hash([COND_DOMAIN, COND_TYPE_POLICY, body], 3)
}

// A typed rule the spend circuit checks itself, no recursion: the payee is on the account's allowlist and one
// payment is at most the cap.
pub fn assert_policy_payment(
    conditions_hash: Field,
    cap: u128,
    payee_owner: Field,
    payee_index: Field,
    payee_path: [Field; ALLOWLIST_DEPTH],
    value: u128,
) {
    let root = shared::lean_imt_inclusion_proof(member_leaf(payee_owner), payee_index, payee_path);
    assert(
        conditions_hash == policy_conditions(root, cap),
        "payee or cap outside the account policy",
    );
    assert(value <= cap, "payment above the account cap");
}

// policy_vk_hash is a witness here: it is bound by the spent note's commitment, and barretenberg constrains
// hash(verification_key) == policy_vk_hash inside the recursive verifier.
pub fn verify_circle_policy(
    conditions_hash: Field,
    circle_id: Field,
    policy_vk_hash: Field,
    params_hash: Field,
    digest: Field,
    verification_key: [Field; POLICY_VK_LEN],
    proof: [Field; POLICY_PROOF_LEN],
) {
    assert(
        conditions_hash == circle_conditions(circle_id, policy_vk_hash, params_hash),
        "spent note is not bound to this circle policy",
    );
    std::verify_proof_with_type(
        verification_key,
        proof,
        [circle_id, params_hash, digest],
        policy_vk_hash,
        POLICY_PROOF_TYPE,
    );
}

mod tests {
    use super::{
        action_digest, ALLOWLIST_DEPTH, assert_policy_payment, CIRCLE_ACTION_DOMAIN,
        circle_conditions, COND_DOMAIN, COND_TYPE_CIRCLE, COND_TYPE_POLICY, MEMBER_DOMAIN,
        member_leaf, PAYLINE_DOMAIN, payline_leaf, policy_conditions, verify_circle_policy,
    };

    global CIRCLE_ID: Field = 7;
    global VK_HASH: Field = 0x1111;
    global PARAMS: Field = 0x2222;

    #[test]
    fn domains_are_pairwise_distinct() {
        let tags = [
            COND_DOMAIN,
            COND_TYPE_CIRCLE,
            COND_TYPE_POLICY,
            CIRCLE_ACTION_DOMAIN,
            MEMBER_DOMAIN,
            PAYLINE_DOMAIN,
        ];
        for i in 0..tags.len() {
            for j in (i + 1)..tags.len() {
                assert(tags[i] != tags[j], "circle domain tags must be pairwise distinct");
            }
        }
    }

    #[test]
    fn conditions_kat() {
        assert(
            circle_conditions(CIRCLE_ID, VK_HASH, PARAMS)
                == 0x2707b78514efbd547d29906bd2d0046cd21654f2c1c4bae4ad1602f88eda6f20,
        );
    }

    #[test]
    fn conditions_bind_every_field() {
        let base = circle_conditions(CIRCLE_ID, VK_HASH, PARAMS);
        assert(base != circle_conditions(CIRCLE_ID + 1, VK_HASH, PARAMS));
        assert(base != circle_conditions(CIRCLE_ID, VK_HASH + 1, PARAMS));
        assert(base != circle_conditions(CIRCLE_ID, VK_HASH, PARAMS + 1));
        assert(base != 0);
    }

    #[test]
    fn digest_binds_every_field() {
        let base = action_digest(1, 2, 3);
        assert(base != action_digest(4, 2, 3));
        assert(base != action_digest(1, 4, 3));
        assert(base != action_digest(1, 2, 4));
        assert(base != action_digest(1, 3, 2));
    }

    #[test]
    fn leaves_are_domain_separated() {
        assert(member_leaf(5) != payline_leaf(5, 0, 0));
        assert(payline_leaf(5, 1, 9) != payline_leaf(5, 2, 9));
    }

    // nargo's executor skips the inner proof, so only the opening assert runs; the recursion itself is gated by
    // the native bb harness.
    #[test(should_fail_with = "spent note is not bound to this circle policy")]
    fn foreign_policy_rejected() {
        verify_circle_policy(
            circle_conditions(CIRCLE_ID, VK_HASH, PARAMS),
            CIRCLE_ID,
            VK_HASH + 1,
            PARAMS,
            0,
            [0; super::POLICY_VK_LEN],
            [0; super::POLICY_PROOF_LEN],
        );
    }

    #[test]
    fn own_policy_opens() {
        verify_circle_policy(
            circle_conditions(CIRCLE_ID, VK_HASH, PARAMS),
            CIRCLE_ID,
            VK_HASH,
            PARAMS,
            0,
            [0; super::POLICY_VK_LEN],
            [0; super::POLICY_PROOF_LEN],
        );
    }

    fn allowlist() -> (Field, [Field; ALLOWLIST_DEPTH]) {
        let mut path = [0; ALLOWLIST_DEPTH];
        path[0] = member_leaf(0x0abc);
        (shared::lean_imt_inclusion_proof(member_leaf(0x55), 0, path), path)
    }

    #[test]
    fn policy_payment_within_rule_accepted() {
        let (root, path) = allowlist();
        assert_policy_payment(policy_conditions(root, 1000), 1000, 0x55, 0, path, 1000);
    }

    #[test(should_fail_with = "payment above the account cap")]
    fn policy_payment_above_cap_rejected() {
        let (root, path) = allowlist();
        assert_policy_payment(policy_conditions(root, 1000), 1000, 0x55, 0, path, 1001);
    }

    #[test(should_fail_with = "payee or cap outside the account policy")]
    fn policy_payee_off_allowlist_rejected() {
        let (root, path) = allowlist();
        assert_policy_payment(policy_conditions(root, 1000), 1000, 0x56, 0, path, 10);
    }

    #[test(should_fail_with = "payee or cap outside the account policy")]
    fn policy_raised_cap_rejected() {
        let (root, path) = allowlist();
        assert_policy_payment(policy_conditions(root, 1000), 2000, 0x55, 0, path, 1500);
    }
}
