use crate::main;
use ::shared::{grumpkin, rule};
use ::shared::note::Note;
use std::embedded_curve_ops::EmbeddedCurvePoint;

global BOUND: Field = 0x0b0b;
global EPH: Field = 0x0e0e;
// A relative timelock of one hour: the words the example flow mints.
global DELTA: Field = 3600;

struct Witness {
    note: Note,
    nk_pub: EmbeddedCurvePoint,
    words: [Field; rule::RULE_WORDS],
}

fn words(t_abs: Field, delta: Field) -> [Field; rule::RULE_WORDS] {
    [t_abs, delta, 0, 0, 0, 0, 0, 0]
}

fn honest() -> Witness {
    let w = words(0, DELTA);
    let mut note = fixtures::output_note(100, fixtures::spender_owner(), 0, EPH);
    note.conditions_hash = rule::rule_hash(rule::KIND_TIMELOCK, w);
    Witness { note, nk_pub: grumpkin::fixed_base(fixtures::SPENDER_NK), words: w }
}

fn run(w: Witness) -> (Field, Field, Field, Field, [Field; 5]) {
    let c = fixtures::compliance_pk();
    main(
        BOUND,
        c.x,
        c.y,
        w.note,
        false,
        fixtures::spender_ak(),
        0,
        w.nk_pub,
        fixtures::SPENDER_TAG,
        EPH,
        w.words,
    )
}

// The rule note's leaf is the plain leaf formula over the same eight fields: wallets and NoteLib compute it unchanged.
#[test]
fn mints_a_timelock_note_with_the_plain_leaf_formula() {
    let w = honest();
    let (leaf, eph_x, value, asset, ct) = run(w);
    assert(leaf == w.note.leaf());
    assert(leaf == KAT_RULE_LEAF);
    assert(w.note.conditions_hash == KAT_RULE);
    assert(eph_x == grumpkin::fixed_base(EPH).x);
    assert(value == 100);
    assert(asset == fixtures::ASSET);
    let pt = fixtures::assert_compliance_opens(
        w.note,
        w.nk_pub.x,
        fixtures::eph_pub_other_root(EPH),
        leaf,
        ct,
    );
    assert(pt[2] == KAT_RULE);
}

#[test(should_fail_with = "output rule slot is not the circuit's rule")]
fn refuses_a_note_without_the_rule() {
    let mut w = honest();
    w.note.conditions_hash = 0;
    let _ = run(w);
}

#[test(should_fail_with = "output rule slot is not the circuit's rule")]
fn refuses_a_kind_outside_its_list() {
    let mut w = honest();
    w.note.conditions_hash = rule::rule_hash(rule::KIND_HTLC, w.words);
    let _ = run(w);
}

#[test(should_fail_with = "output rule slot is not the circuit's rule")]
fn refuses_words_the_rule_slot_does_not_hold() {
    let mut w = honest();
    w.words = words(0, DELTA + 1);
    let _ = run(w);
}

#[test(should_fail_with = "timelock words past delta must be zero")]
fn refuses_a_stray_word() {
    let mut w = honest();
    w.words[5] = 1;
    w.note.conditions_hash = rule::rule_hash(rule::KIND_TIMELOCK, w.words);
    let _ = run(w);
}

// Same literals in evm-contracts RuleExample.test.ts.
global KAT_RULE: Field = 0x0509f5b899e6134b46de3980f80f388fc875bdf56a1b61aa958b4bebc48d0388;
global KAT_RULE_LEAF: Field = 0x1efdbdc9825f7ebf70c686b6f7cbe682d8d213c036b48ee6cd4a9ff4d9fcb88e;
