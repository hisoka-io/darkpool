use crate::rule::{KIND_HTLC, lock_hash, reveal_mask, Rule};
use ecdh::{bjj::BJJ, ECDHTrait, Point};
use shared::mutation;
use shared::note::{Note, NOTE_TYPE_CONDITIONAL};
use shared::SUBORDER;
use shared::test_fixtures::{FIXTURE_COMPLIANCE_X, FIXTURE_COMPLIANCE_Y};
use shared::TREE_DEPTH;

global ASSET: Field = 0x1234567890123456789012345678901234567890;
global CLAIM_SCALAR: Field = 789;
global REFUND_SCALAR: Field = 42;
global CLAIM_OWNER: Field = 0x2874ae964d8b283e2f521a7f14125fc92747bb9770139b8d4b70ee09e2d83785;
global REFUND_OWNER: Field = 0x2c032008127acb719f8f2a62494ff55b9aa9b4afe21dd672e18ae6476efa162d;
global PREIMAGE: Field = 0x5ec2e7;
global HASHLOCK: Field = 0x0645555933c00b64a494f2a9fafa1ad6994af2c147d710af45bed103caebfb56;
global TIMEOUT: Field = 1800000000;
global RULE_HASH: Field = 0x12b5fc397285bde71910ae19d40b042d582e610fbd39db06a2e41bf34e6c2958;
global HTLC_PSI: Field = 0x0981a88f9e119b057498a4ab99ed5379a1ea91c642454fc0c07aacc1f5cd5731;
global REVEAL: Field = 0x0470acef1eb9038bd5163f5d500b5df693ef157457496de86de983f966042315;
global HTLC_LEAF: Field = 0x021bcf38d8ebe9e540203a00655b9f7d9a8e0551ff164fe4278c7c34e8382de4;
global HTLC_NULLIFIER: Field = 0x2761654f0b4e9f47ac9bafe900c723ead042a888da718a34b6ecc8036850755e;
global CHANGE_EPH: Field = 8;
global WVAL: u128 = 40;
// The HTLC leaf at index 3 behind leaves 0x11, 0x22, 0x33 (TS LeanIMT computes the same root).
global LEAF3_SIBLING1: Field = 0x0f1280f3755ec9fc46504af889f29826bf412349b9a71013930ae2ed92f71810;
global LEAF3_ROOT: Field = 0x2297d904a5cbe12bbc8fb2660d52b9a9df3dc31c17891f9f9982d9f227edd5b0;
global LEAF3_NULLIFIER: Field = 0x1eca4b9cfaf0e91cfc6c67cd79be1d3627c5c9bca9df6918f02d39aaa5457c97;
global LEAF3_CHANGE_LEAF: Field =
    0x1725120ad42cd7d4ef690abb7fd937e8067951564a4d91a282099c0688bfa152;

fn htlc_rule() -> Rule {
    Rule { kind: KIND_HTLC, words: [HASHLOCK, REFUND_OWNER, TIMEOUT, 0, 0, 0] }
}

fn htlc_note() -> Note {
    Note {
        note_version: 1,
        asset_id: ASSET,
        note_type: NOTE_TYPE_CONDITIONAL,
        conditions_hash: RULE_HASH,
        value: 100,
        owner: CLAIM_OWNER,
        psi: HTLC_PSI,
        parents: 0,
    }
}

// The withdraw KAT's change note and ephemeral: the HTLC's change outputs must equal withdraw's byte for byte.
fn change_note() -> Note {
    Note {
        note_version: 1,
        asset_id: ASSET,
        note_type: 0,
        conditions_hash: 0,
        value: 60,
        owner: CLAIM_OWNER,
        psi: 0x094cb623c946044df25c471166b70569c57b22e5b6af36baeb1349c48a4ba160,
        parents: 0,
    }
}

struct Spend {
    wval: u128,
    now: Field,
    note: Note,
    rule: Rule,
    refund: bool,
    preimage: Field,
    reveal: Field,
    scalar: Field,
    index: Field,
    path: [Field; TREE_DEPTH],
    change: Note,
    compliance: Point,
}

fn claim(now: Field) -> Spend {
    Spend {
        wval: WVAL,
        now,
        note: htlc_note(),
        rule: htlc_rule(),
        refund: false,
        preimage: PREIMAGE,
        reveal: REVEAL,
        scalar: CLAIM_SCALAR,
        index: 0,
        path: [0; TREE_DEPTH],
        change: change_note(),
        compliance: Point { x: FIXTURE_COMPLIANCE_X, y: FIXTURE_COMPLIANCE_Y },
    }
}

fn refund(now: Field) -> Spend {
    Spend {
        wval: WVAL,
        now,
        note: htlc_note(),
        rule: htlc_rule(),
        refund: true,
        preimage: 0,
        reveal: 0x1234,
        scalar: REFUND_SCALAR,
        index: 0,
        path: [0; TREE_DEPTH],
        change: change_note(),
        compliance: Point { x: FIXTURE_COMPLIANCE_X, y: FIXTURE_COMPLIANCE_Y },
    }
}

fn at_leaf_three(s: Spend) -> Spend {
    let mut out = s;
    out.index = 3;
    out.path[0] = 0x33;
    out.path[1] = LEAF3_SIBLING1;
    out.change.parents = 3;
    out
}

// The note's conditions_hash re-committed to a mutated rule, so the failure lands on the rule check under test.
fn with_rule(s: Spend, rule: Rule) -> Spend {
    let mut out = s;
    out.rule = rule;
    out.note.conditions_hash = rule.hash();
    out
}

fn run(s: Spend) -> (Field, Field, Field, Field, Field, [Field; 7], Field) {
    super::main(
        s.wval,
        0,
        0,
        s.compliance.x,
        s.compliance.y,
        s.now,
        s.note,
        s.rule,
        s.refund,
        s.preimage,
        s.reveal,
        s.scalar,
        s.index,
        s.path,
        s.change,
        CHANGE_EPH,
    )
}

// TS/Noir parity golden: packages/wallets experimental conditions test pins the same literals.
#[test]
fn kat_rule_lock_reveal() {
    assert(lock_hash(PREIMAGE) == HASHLOCK);
    assert(htlc_rule().hash() == RULE_HASH);
    assert(PREIMAGE + reveal_mask(HTLC_PSI) == REVEAL);
    assert(htlc_note().leaf() == HTLC_LEAF);
}

#[test]
fn kat_twins_match_shared_goldens() {
    let in_pub = Point {
        x: 0x158b1d9682257c0832785c20b002c360b7f84f59f253e667659cf90c1455f764,
        y: 0x132a0f65758b4775374cfc0a98d7f8a186e1cad626e4e4cd37b73532d7e50101,
    };
    assert(super::pubkey_owner(in_pub) == CLAIM_OWNER);
    assert(super::pubkey_owner(BJJ::new(REFUND_SCALAR).derive_public_key()) == REFUND_OWNER);
    assert(
        super::nullifier(
            0x0441d9b1006cd55062a6458b5dd1db14869f1a5c8fbc66f73032208c2b109956,
            3,
        )
            == 0x0ced8160f191dfff5c3432bc36f182188226143b294192021ea754f282075897,
    );
}

#[test]
fn kat_claim_matches_withdraw_change_outputs() {
    let (nf, root, asset, change_leaf, epk_x, ct, reveal) = run(claim(0));
    assert(nf == HTLC_NULLIFIER);
    assert(root == HTLC_LEAF);
    assert(asset == ASSET);
    assert(change_leaf == 0x18509db8cff8ae040ded2a5ef14477885362213786db084c16c4b544f62776ef);
    assert(epk_x == 0x10c347ae3592776a678f9fc29ecd029f8297367209a4f28f7cb49b09bffd4145);
    assert(ct[0] == 0x2bbfb5aee72b9356d592a976eac4ad5286227a78e9daa3d8c2cb843c882fdf2e);
    assert(reveal == REVEAL);
}

#[test]
fn refund_at_timeout_posts_the_claim_nullifier() {
    let (claim_nf, claim_root, _, claim_change, _, _, _) = run(claim(0));
    let (refund_nf, refund_root, _, refund_change, _, _, refund_reveal) = run(refund(TIMEOUT));
    assert(refund_nf == claim_nf);
    assert(refund_root == claim_root);
    assert(refund_change == claim_change);
    assert(refund_reveal == 0x1234);
}

// A non-zero index with non-zero siblings: the index must reach both the membership path and the nullifier.
#[test]
fn kat_claim_at_leaf_three_binds_index_into_root_and_nullifier() {
    let (nf, root, _, change_leaf, _, _, _) = run(at_leaf_three(claim(0)));
    assert(nf == LEAF3_NULLIFIER);
    assert(root == LEAF3_ROOT);
    assert(change_leaf == LEAF3_CHANGE_LEAF);
}

#[test]
fn kat_refund_at_leaf_three_posts_the_claim_nullifier() {
    let (nf, root, _, _, _, _, _) = run(at_leaf_three(refund(TIMEOUT)));
    assert(nf == LEAF3_NULLIFIER);
    assert(root == LEAF3_ROOT);
}

#[test(should_fail_with = "non-canonical leaf index: right child at empty level")]
fn m_leaf_index_without_siblings() {
    let mut s = claim(0);
    s.index = 3;
    s.change.parents = 3;
    let _ = run(s);
}

#[test(should_fail_with = "compliance key must not be the identity")]
fn m_compliance_identity() {
    let mut s = claim(0);
    s.compliance = mutation::bad_identity();
    let _ = run(s);
}

#[test(should_fail_with = "compliance key not in prime-order subgroup")]
fn m_compliance_small_order() {
    let mut s = claim(0);
    s.compliance = mutation::bad_small_order();
    let _ = run(s);
}

#[test(should_fail_with = "compliance key not in prime-order subgroup")]
fn m_compliance_non_subgroup() {
    let mut s = claim(0);
    s.compliance = mutation::bad_non_subgroup();
    let _ = run(s);
}

#[test]
fn claim_stays_open_after_timeout() {
    let (nf, _, _, _, _, _, _) = run(claim(TIMEOUT + 1));
    assert(nf == HTLC_NULLIFIER);
}

#[test]
fn counterparty_recovers_preimage_from_reveal() {
    let (_, _, _, _, _, _, reveal) = run(claim(0));
    let recovered = reveal - reveal_mask(HTLC_PSI);
    assert(recovered == PREIMAGE);
    assert(lock_hash(recovered) == HASHLOCK);
}

#[test]
fn timestamp_at_u64_max_accepted() {
    let _ = run(refund(0xffffffffffffffff));
}

#[test(should_fail_with = "preimage does not open the hashlock")]
fn m_claim_wrong_preimage() {
    let mut s = claim(0);
    s.preimage = PREIMAGE + 1;
    s.reveal = s.preimage + reveal_mask(HTLC_PSI);
    let _ = run(s);
}

#[test(should_fail_with = "reveal does not carry the preimage")]
fn m_claim_reveal_withheld() {
    let mut s = claim(0);
    s.reveal = 0;
    let _ = run(s);
}

#[test(should_fail_with = "reveal does not carry the preimage")]
fn m_claim_reveal_unmasked() {
    let mut s = claim(0);
    s.reveal = PREIMAGE;
    let _ = run(s);
}

#[test(should_fail_with = "spender does not own this note")]
fn m_claim_by_refund_key() {
    let mut s = claim(0);
    s.scalar = REFUND_SCALAR;
    let _ = run(s);
}

#[test(should_fail_with = "spender does not own this note")]
fn m_claim_owner_mutated() {
    let mut s = claim(0);
    s.note.owner = 0xdeadbeef;
    let _ = run(s);
}

#[test(should_fail_with = "HTLC refund before timeout")]
fn m_refund_one_second_early() {
    let _ = run(refund(TIMEOUT - 1));
}

#[test(should_fail_with = "HTLC refund before timeout")]
fn m_refund_at_zero_time() {
    let _ = run(refund(0));
}

#[test(should_fail_with = "spender does not own the refund branch")]
fn m_refund_by_claim_key() {
    let mut s = refund(TIMEOUT);
    s.scalar = CLAIM_SCALAR;
    let _ = run(s);
}

#[test(should_fail_with = "spender does not own the refund branch")]
fn m_refund_owner_swapped_in_rule() {
    let s = with_rule(
        refund(TIMEOUT),
        Rule { kind: KIND_HTLC, words: [HASHLOCK, CLAIM_OWNER, TIMEOUT, 0, 0, 0] },
    );
    let mut t = s;
    t.scalar = REFUND_SCALAR;
    let _ = run(t);
}

#[test(should_fail_with = "conditions_hash does not open to the rule")]
fn m_rule_timeout_lowered() {
    let mut s = refund(TIMEOUT - 1);
    s.rule = Rule { kind: KIND_HTLC, words: [HASHLOCK, REFUND_OWNER, TIMEOUT - 1, 0, 0, 0] };
    let _ = run(s);
}

#[test(should_fail_with = "conditions_hash does not open to the rule")]
fn m_rule_hashlock_swapped() {
    let mut s = claim(0);
    s.rule =
        Rule { kind: KIND_HTLC, words: [lock_hash(PREIMAGE + 1), REFUND_OWNER, TIMEOUT, 0, 0, 0] };
    s.preimage = PREIMAGE + 1;
    s.reveal = s.preimage + reveal_mask(HTLC_PSI);
    let _ = run(s);
}

#[test(should_fail_with = "conditions_hash does not open to the rule")]
fn m_conditional_note_with_zero_conditions() {
    let mut s = claim(0);
    s.note.conditions_hash = 0;
    let _ = run(s);
}

#[test(should_fail_with = "rule kind is not HTLC")]
fn m_rule_kind_timelock() {
    let s = with_rule(
        claim(0),
        Rule { kind: 1, words: [HASHLOCK, REFUND_OWNER, TIMEOUT, 0, 0, 0] },
    );
    let _ = run(s);
}

#[test(should_fail_with = "HTLC rule unused words must be zero")]
fn m_rule_unused_word_set() {
    let s = with_rule(
        claim(0),
        Rule { kind: KIND_HTLC, words: [HASHLOCK, REFUND_OWNER, TIMEOUT, 0, 0, 1] },
    );
    let _ = run(s);
}

#[test(should_fail_with = "call to assert_max_bit_size")]
fn m_rule_timeout_above_u64() {
    let s = with_rule(
        refund(0xffffffffffffffff),
        Rule { kind: KIND_HTLC, words: [HASHLOCK, REFUND_OWNER, 0x10000000000000000, 0, 0, 0] },
    );
    let _ = run(s);
}

#[test(should_fail_with = "call to assert_max_bit_size")]
fn m_timestamp_above_u64() {
    let _ = run(refund(0x10000000000000000));
}

#[test(should_fail_with = "unexpected note type")]
fn m_standard_note_type() {
    let mut s = claim(0);
    s.note.note_type = 0;
    let _ = run(s);
}

#[test(should_fail_with = "unexpected note type")]
fn m_multisig_note_type() {
    let mut s = claim(0);
    s.note.note_type = 1;
    let _ = run(s);
}

#[test(should_fail_with = "unexpected note version")]
fn m_note_version() {
    let mut s = claim(0);
    s.note.note_version = 2;
    let _ = run(s);
}

#[test(should_fail_with = "value not conserved")]
fn m_value_inflation() {
    let mut s = claim(0);
    s.change.value = 100;
    let _ = run(s);
}

#[test(should_fail_with = "asset mismatch")]
fn m_change_asset() {
    let mut s = claim(0);
    s.change.asset_id = 0x1111111111111111111111111111111111111111;
    let _ = run(s);
}

#[test(should_fail_with = "output parents not bound to consumed inputs")]
fn m_change_parents_forged() {
    let mut s = claim(0);
    s.change.parents = 0x100000000;
    let _ = run(s);
}

#[test(should_fail_with = "self note must be STANDARD")]
fn m_change_stays_conditional() {
    let mut s = claim(0);
    s.change.note_type = NOTE_TYPE_CONDITIONAL;
    let _ = run(s);
}

#[test(should_fail_with = "note conditions_hash must be zero")]
fn m_change_carries_rule() {
    let mut s = claim(0);
    s.change.conditions_hash = RULE_HASH;
    let _ = run(s);
}

#[test(should_fail_with = "scalar must be non-zero")]
fn m_spend_scalar_zero() {
    let mut s = claim(0);
    s.scalar = 0;
    let _ = run(s);
}

#[test(should_fail_with = "scalar not in BabyJubJub prime-order subgroup")]
fn m_spend_scalar_ge_suborder() {
    let mut s = claim(0);
    s.scalar = SUBORDER;
    let _ = run(s);
}
