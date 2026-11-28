//! Private circles: a note whose conditions_hash opens to (circle_id, policy_vk_hash, params_hash) spends only
//! with a proof of that circle's own policy circuit, verified recursively inside one spend circuit whose
//! verification key is the same for every circle.

use ecdh::Point;
use poseidon::poseidon2::Poseidon2;
use shared::mint::{mint_self_note, SelfMint};
use shared::note::Note;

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

// The nullifier makes a policy proof single-use; the spent leaf pins the input plaintext (owner, value, condition)
// and the two output leaves pin every output plaintext the policy judged.
pub fn action_digest(
    nullifier: Field,
    spent_leaf: Field,
    memo_leaf: Field,
    change_leaf: Field,
) -> Field {
    Poseidon2::hash(
        [CIRCLE_ACTION_DOMAIN, nullifier, spent_leaf, memo_leaf, change_leaf],
        5,
    )
}

// A rule binds the note it sits on, so the change must stay with the same owner under the same condition;
// otherwise the whole value leaves through the change output and the rule is gone after one hop.
pub fn assert_change_stays(spent: Note, change: Note) {
    assert(change.owner == spent.owner, "change must stay with the spent note's owner");
    assert(
        change.conditions_hash == spent.conditions_hash,
        "change must carry the spent note's condition",
    );
}

// Position of conditions_hash in the transmitted DEM fields (shared mint transmitted_fields, wallets dem.ts).
global CONDITIONS_DEM_INDEX: u32 = 3;

// shared's mint_common accepts only conditions_hash == 0. The DEM adds a plaintext-independent pad per field, so
// minting the zero-condition twin and adding the condition to its word gives the conditioned note's ciphertext;
// the leaf is recomputed over the real plaintext. Every other mint check (psi binding, owner, type, even-y) runs
// unchanged on the twin, which differs only in conditions_hash.
pub fn mint_conditioned_self_note(note: Note, eph: Field, compliance_pk: Point) -> SelfMint {
    let mut twin = note;
    twin.conditions_hash = 0;
    let mut minted = mint_self_note(twin, eph, compliance_pk);
    minted.ciphertext[CONDITIONS_DEM_INDEX] += note.conditions_hash;
    minted.leaf = note.leaf();
    minted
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

// The payee is on the account's allowlist and one payment is at most the cap.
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

// A typed rule the spend circuit checks itself, no recursion. NONE (conditions_hash 0) is a plain spend whose
// change stays plain; any other value must open to a POLICY rule, which judges the payment and keeps the change
// under the same owner and rule.
pub fn assert_policy_spend(
    spent: Note,
    memo: Note,
    change: Note,
    cap: u128,
    payee_index: Field,
    payee_path: [Field; ALLOWLIST_DEPTH],
) {
    if spent.conditions_hash == 0 {
        assert(change.conditions_hash == 0, "plain spend must mint a plain change");
    } else {
        assert_policy_payment(
            spent.conditions_hash,
            cap,
            memo.owner,
            payee_index,
            payee_path,
            memo.value,
        );
        assert_change_stays(spent, change);
    }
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
        action_digest, ALLOWLIST_DEPTH, assert_change_stays, assert_policy_payment,
        assert_policy_spend, CIRCLE_ACTION_DOMAIN, circle_conditions, COND_DOMAIN, COND_TYPE_CIRCLE,
        COND_TYPE_POLICY, MEMBER_DOMAIN, member_leaf, mint_conditioned_self_note, PAYLINE_DOMAIN,
        payline_leaf, policy_conditions, verify_circle_policy,
    };
    use shared::mint::mint_self_note;
    use shared::note::Note;
    use shared::test_fixtures::fixture_compliance_pk;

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
        let base = action_digest(1, 2, 3, 4);
        assert(base != action_digest(5, 2, 3, 4));
        assert(base != action_digest(1, 5, 3, 4));
        assert(base != action_digest(1, 2, 5, 4));
        assert(base != action_digest(1, 2, 3, 5));
        assert(base != action_digest(1, 2, 4, 3));
    }

    // Value from the wallets TS Poseidon2 over the same five words.
    #[test]
    fn digest_kat() {
        assert(
            action_digest(1, 2, 3, 4)
                == 0x0dfbf86d353e4a64d93184fdbe1d81f517c1d70541f033d9a0bf8502d36acf9c,
        );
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

    global OWNER: Field = 0x2874ae964d8b283e2f521a7f14125fc92747bb9770139b8d4b70ee09e2d83785;
    global PAYEE: Field = 0x55;

    fn plain(value: u128, owner: Field) -> Note {
        Note {
            note_version: 1,
            asset_id: 0x1234567890123456789012345678901234567890,
            note_type: 0,
            conditions_hash: 0,
            value,
            owner,
            psi: 0x0b78b93ec011fe550e1f125af7f7fa286a69a839cca56d248fa04abfe9312f7b,
            parents: 0,
        }
    }

    fn ruled(value: u128, owner: Field, rule: Field) -> Note {
        let mut n = plain(value, owner);
        n.conditions_hash = rule;
        n
    }

    #[test]
    fn change_staying_accepted() {
        assert_change_stays(ruled(100, OWNER, 9), ruled(60, OWNER, 9));
    }

    #[test(should_fail_with = "change must stay with the spent note's owner")]
    fn change_to_other_owner_rejected() {
        assert_change_stays(ruled(100, OWNER, 9), ruled(100, 0xdead, 9));
    }

    #[test(should_fail_with = "change must carry the spent note's condition")]
    fn change_dropping_condition_rejected() {
        assert_change_stays(ruled(100, OWNER, 9), ruled(60, OWNER, 0));
    }

    #[test]
    fn policy_spend_within_rule_accepted() {
        let (root, path) = allowlist();
        let rule = policy_conditions(root, 50);
        assert_policy_spend(
            ruled(100, OWNER, rule),
            plain(40, PAYEE),
            ruled(60, OWNER, rule),
            50,
            0,
            path,
        );
    }

    #[test(should_fail_with = "change must stay with the spent note's owner")]
    fn policy_spend_value_through_change_rejected() {
        let (root, path) = allowlist();
        let rule = policy_conditions(root, 50);
        assert_policy_spend(
            ruled(100, OWNER, rule),
            plain(0, PAYEE),
            ruled(100, 0xdead, rule),
            50,
            0,
            path,
        );
    }

    #[test(should_fail_with = "change must carry the spent note's condition")]
    fn policy_spend_dropping_rule_rejected() {
        let (root, path) = allowlist();
        let rule = policy_conditions(root, 50);
        assert_policy_spend(
            ruled(100, OWNER, rule),
            plain(40, PAYEE),
            plain(60, OWNER),
            50,
            0,
            path,
        );
    }

    #[test(should_fail_with = "payee or cap outside the account policy")]
    fn policy_spend_on_circle_note_rejected() {
        let (_, path) = allowlist();
        let rule = circle_conditions(CIRCLE_ID, VK_HASH, PARAMS);
        assert_policy_spend(
            ruled(100, OWNER, rule),
            plain(40, PAYEE),
            ruled(60, OWNER, rule),
            50,
            0,
            path,
        );
    }

    #[test]
    fn plain_spend_accepted_with_any_payee() {
        assert_policy_spend(
            plain(100, OWNER),
            plain(100, 0x77),
            plain(0, 0x88),
            0,
            0,
            [0; ALLOWLIST_DEPTH],
        );
    }

    #[test(should_fail_with = "plain spend must mint a plain change")]
    fn plain_spend_minting_a_rule_rejected() {
        assert_policy_spend(
            plain(100, OWNER),
            plain(40, 0x77),
            ruled(60, OWNER, 9),
            0,
            0,
            [0; ALLOWLIST_DEPTH],
        );
    }

    // eph 9 and this psi are the production transfer KAT's change mint (psi bound to the fixture compliance key).
    #[test]
    fn conditioned_mint_matches_plain_mint_at_zero() {
        let n = plain(60, OWNER);
        let a = mint_conditioned_self_note(n, 9, fixture_compliance_pk());
        let b = mint_self_note(n, 9, fixture_compliance_pk());
        assert(a.leaf == b.leaf);
        assert(a.leaf == 0x1dfb591c5a79719d6d3b8f3c602079a6c186a567bd8b3d1d8e7993a660ac5983);
        assert(a.eph_pub.x == b.eph_pub.x);
        for k in 0..7 {
            assert(a.ciphertext[k] == b.ciphertext[k]);
        }
        assert(
            a.ciphertext[6] == 0x186a5c31e828e71e5f90dd57189b8c718fc107fecda0a132f22e705a6896c8d6,
        );
    }

    // ciphertext[3] is the wallets TS demEncrypt of the same plaintext under the same CEK, so a TS wallet decrypts
    // the conditioned change.
    #[test]
    fn conditioned_mint_moves_only_the_condition_word() {
        let rule: Field = 0x0abc;
        let a = mint_conditioned_self_note(ruled(60, OWNER, rule), 9, fixture_compliance_pk());
        let b = mint_self_note(plain(60, OWNER), 9, fixture_compliance_pk());
        assert(a.leaf == ruled(60, OWNER, rule).leaf());
        assert(a.leaf != b.leaf);
        for k in 0..7 {
            if k == 3 {
                assert(a.ciphertext[k] - b.ciphertext[k] == rule);
            } else {
                assert(a.ciphertext[k] == b.ciphertext[k]);
            }
        }
        assert(
            a.ciphertext[3] == 0x208beb9124bdd6633db485f1a8fec05fe5a51dac055a19b30b3db487412c9229,
        );
    }
}
