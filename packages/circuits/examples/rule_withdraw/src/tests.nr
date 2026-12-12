use crate::main;
use ::shared::{keys, message, rule, sponge, TREE_DEPTH};
use ::shared::note::{Note, pack_parents};
use std::embedded_curve_ops::EmbeddedCurvePoint;

global BOUND: Field = 0x0b0b;
global INDEX: Field = 1;
global SIBLING: Field = 0x5151;
global CHANGE_EPH: Field = 0x0e0e;
global NONCE: Field = 0x0d0d;
global INPUT_PSI: Field = 0x0a11ce;
global RECIPIENT: Field = 0xc0;
// fixtures::TIME_WORD: now 1,900,000,000 over a root stamped one hour earlier.
global NOW: Field = 1900000000;
global ROOT_TIME: Field = 1900000000 - 3600;

struct Witness {
    time_word: Field,
    old: Note,
    words: [Field; rule::RULE_WORDS],
    r: EmbeddedCurvePoint,
    z: Field,
    change: Note,
}

fn timelock(delta: Field) -> [Field; rule::RULE_WORDS] {
    [0, delta, 0, 0, 0, 0, 0, 0]
}

fn under(words: [Field; rule::RULE_WORDS], conditions: Field, time_word: Field) -> Witness {
    let c = fixtures::compliance_pk();
    let owner = fixtures::spender_owner();
    let mut old = fixtures::note(100, owner, INPUT_PSI, 0, c.x);
    old.conditions_hash = conditions;
    let change = fixtures::output_note(60, owner, pack_parents(INDEX, 0), CHANGE_EPH);
    let nf = keys::nullifier(fixtures::SPENDER_NK, c, INPUT_PSI, INDEX);
    let m = message::withdraw(nf, change.leaf(), 40, fixtures::ASSET, BOUND);
    let (r, z) = fixtures::sign_unit(m, NONCE);
    Witness { time_word, old, words, r, z, change }
}

fn honest() -> Witness {
    let words = timelock(3600);
    under(
        words,
        rule::rule_hash(rule::KIND_TIMELOCK, words),
        fixtures::TIME_WORD,
    )
}

fn run(w: Witness) -> (Field, Field, Field, Field, Field, [Field; 5]) {
    let c = fixtures::compliance_pk();
    let mut path: [Field; TREE_DEPTH] = [0; TREE_DEPTH];
    path[0] = SIBLING;
    main(
        BOUND,
        w.time_word,
        fixtures::ks_root(),
        fixtures::HOOK_ROOT,
        c.x,
        c.y,
        RECIPIENT,
        40,
        w.old,
        fixtures::spender_ak(),
        fixtures::SPENDER_NK,
        fixtures::SPENDER_TAG,
        fixtures::key_keystore(),
        c,
        INDEX,
        path,
        w.r,
        w.z,
        w.change,
        CHANGE_EPH,
        0,
        w.words,
    )
}

// The lock is exactly one hour and the root is exactly one hour old: it opens, with the plain nullifier formula.
#[test]
fn opens_once_the_root_is_as_old_as_the_lock() {
    let w = honest();
    let (nf, _, asset, change_leaf, _, _) = run(w);
    assert(
        nf
            == keys::nullifier(
                fixtures::SPENDER_NK,
                fixtures::compliance_pk(),
                INPUT_PSI,
                INDEX,
            ),
    );
    assert(asset == fixtures::ASSET);
    assert(change_leaf == w.change.leaf());
}

#[test(should_fail_with = "relative timelock not reached")]
fn refuses_one_second_before_the_lock_opens() {
    let words = timelock(3601);
    let _ = run(
        under(
            words,
            rule::rule_hash(rule::KIND_TIMELOCK, words),
            fixtures::TIME_WORD,
        ),
    );
}

#[test(should_fail_with = "a relative timelock needs a stamped root")]
fn refuses_root_time_zero() {
    let w = honest();
    let _ = run(under(w.words, w.old.conditions_hash, NOW));
}

#[test(should_fail_with = "relative timelock not reached")]
fn reads_root_time_from_the_high_half() {
    let w = honest();
    let _ = run(
        under(
            w.words,
            w.old.conditions_hash,
            NOW + (ROOT_TIME + 1) * sponge::TWO_POW_64,
        ),
    );
}

#[test(should_fail_with = "input carries a rule this circuit does not enforce")]
fn refuses_a_plain_note() {
    let w = honest();
    let _ = run(under(w.words, 0, fixtures::TIME_WORD));
}

#[test(should_fail_with = "input carries a rule this circuit does not enforce")]
fn refuses_a_kind_outside_its_list() {
    let w = honest();
    let _ = run(
        under(
            w.words,
            rule::rule_hash(rule::KIND_HTLC, w.words),
            fixtures::TIME_WORD,
        ),
    );
}

// The rule is consumed: a change output that keeps it is refused.
#[test(should_fail_with = "output rule slot must be zero")]
fn refuses_a_change_that_keeps_the_rule() {
    let mut w = honest();
    w.change.conditions_hash = w.old.conditions_hash;
    let _ = run(w);
}
