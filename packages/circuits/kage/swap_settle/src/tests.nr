use crate::main;
use ::fixtures::{MAKER_BOUND, SwapSide, TAKER_BOUND, TAKER_NONCE};
use ::kage_lib::{INTENT_OUT_LEN, INTENT_PI_LEN, INTENT_PROOF_LEN, INTENT_VK_LEN, PREFIX_LEN};
use ::kage_lib::SETTLE_OUT_LEN;
use ::shared::message;

global TAKER_MIN: u128 = 45;
global MAKER_MIN: u128 = 55;
global TAKER_SALT: Field = 0x5a17a;
global MAKER_SALT: Field = 0x5a17b;

// The maker proves a minute after the taker under the same root, with its own keystore root and hook root, so the
// settle words show whose spend context the pool checks for each party.
global TAKER_HOOK_ROOT: Field = 0x400a;
global MAKER_TIME_WORD: Field = fixtures::TIME_WORD + 60;
global MAKER_KS_ROOT: Field = 0x4b52;
global MAKER_HOOK_ROOT: Field = 0x400b;

fn intent_words() -> [Field; INTENT_PI_LEN] {
    intent_words_with(fixtures::HOOK_ROOT)
}

fn intent_words_with(hook_root: Field) -> [Field; INTENT_PI_LEN] {
    let c = fixtures::compliance_pk();
    let mut t = fixtures::swap_taker();
    let m = message::swap_intent(
        fixtures::swap_nullifier(t),
        t.out_a.leaf(),
        t.out_b.leaf(),
        TAKER_BOUND,
    );
    t = fixtures::swap_sign_unit(t, m, TAKER_NONCE);
    let out: [Field; INTENT_OUT_LEN] = kage_lib::intent(
        TAKER_BOUND,
        fixtures::TIME_WORD,
        fixtures::ks_root(),
        c,
        t.note_in,
        t.ak,
        t.nk,
        t.ks,
        c,
        t.index,
        t.path,
        t.r,
        t.z,
        60,
        t.out_a,
        t.eph_a,
        t.blind_a,
        t.out_b,
        t.eph_b,
        t.blind_b,
    );
    let mut w = [0; INTENT_PI_LEN];
    let prefix = [TAKER_BOUND, fixtures::TIME_WORD, fixtures::ks_root(), hook_root, c.x, c.y];
    for i in 0..PREFIX_LEN {
        w[i] = prefix[i];
    }
    for i in 0..INTENT_OUT_LEN {
        w[PREFIX_LEN + i] = out[i];
    }
    w
}

fn signed_maker() -> SwapSide {
    let mk = fixtures::swap_maker();
    let m = message::swap_settle(
        fixtures::swap_nullifier(mk),
        mk.out_a.leaf(),
        mk.out_b.leaf(),
        MAKER_BOUND,
    );
    fixtures::swap_sign_maker(mk, m)
}

fn run(mk: SwapSide) -> [Field; SETTLE_OUT_LEN] {
    run_with(
        mk,
        [fixtures::TIME_WORD, fixtures::ks_root(), fixtures::HOOK_ROOT],
        intent_words(),
    )
}

// maker_words: the maker's own time word, keystore root and hook root.
fn run_with(
    mk: SwapSide,
    maker_words: [Field; 3],
    words: [Field; INTENT_PI_LEN],
) -> [Field; SETTLE_OUT_LEN] {
    let c = fixtures::compliance_pk();
    main(
        MAKER_BOUND,
        maker_words[0],
        maker_words[1],
        maker_words[2],
        c.x,
        c.y,
        [0; INTENT_VK_LEN],
        [0; INTENT_PROOF_LEN],
        words,
        TAKER_MIN,
        TAKER_SALT,
        mk.note_in,
        mk.ak,
        mk.nk,
        mk.ks,
        c,
        mk.index,
        mk.path,
        mk.r,
        mk.z,
        MAKER_MIN,
        MAKER_SALT,
        mk.out_a,
        mk.eph_a,
        mk.blind_a,
        mk.out_b,
        mk.eph_b,
        mk.blind_b,
    )
}

// nargo's executor does not check the inner proof, so zero key and proof words run the outer statement only; the
// recursion itself is proved natively by the prover's Kage gate.
#[test]
fn kat_swap_settle() {
    let mk = signed_maker();
    let out = run(mk);
    assert(out[0] == TAKER_BOUND);
    assert(out[4] == KAT_TAKER_TERMS);
    assert(out[5] == KAT_MAKER_TERMS);
    assert(out[6] == KAT_TAKER_NF);
    assert(out[7] == fixtures::swap_nullifier(mk));
    assert(out[7] == KAT_MAKER_NF);
    assert(out[8] == KAT_ROOT);
    assert(out[23] == mk.out_a.leaf());
    assert(out[23] == KAT_MAKER_RECEIVED_LEAF);
    assert(out[30] == KAT_MAKER_CHANGE_LEAF);
    assert(out[32] == KAT_MAKER_CHANGE_CT_0);
}

// The pool runs the spend checks of party 1 (keystore root, root time, hook root) on words 7 to 9, so they must be the
// taker's intent words, never the maker's own prefix.
#[test]
fn the_takers_spend_words_follow_its_intent_not_the_makers_prefix() {
    let words = intent_words_with(TAKER_HOOK_ROOT);
    let maker_words = [MAKER_TIME_WORD, MAKER_KS_ROOT, MAKER_HOOK_ROOT];
    let out = run_with(signed_maker(), maker_words, words);
    assert(out[0] == words[0]);
    for i in 0..3 {
        assert(out[1 + i] == words[1 + i]);
        assert(out[1 + i] != maker_words[i]);
    }
    assert(out[1] == fixtures::TIME_WORD);
    assert(out[2] == fixtures::ks_root());
    assert(out[3] == TAKER_HOOK_ROOT);
}

#[test(should_fail_with = "maker must receive exactly the taker's give value")]
fn rejects_a_maker_that_keeps_one_unit_more() {
    let mut mk = fixtures::swap_maker();
    mk.out_a.value = 61;
    let m = message::swap_settle(
        fixtures::swap_nullifier(mk),
        mk.out_a.leaf(),
        mk.out_b.leaf(),
        MAKER_BOUND,
    );
    let _ = run(fixtures::swap_sign_maker(mk, m));
}

global KAT_TAKER_TERMS: Field = 0x164fafd1bd02ad8e055fe24c94a59147dcf3d2f19fdce00d69f038b03c478460;
global KAT_MAKER_TERMS: Field = 0x28fc4b6aa61a98bc7aa758815b0755ce2ce3028036f4584801ccb25a23d502b1;
global KAT_TAKER_NF: Field = 0x03f3c44a2b70b4e554157c4098e0ff5b01c90d76d61826adec6ba5a6def561c6;
global KAT_MAKER_NF: Field = 0x0eae61db45406d54e82d87ea85687a522d0a7fa280599a292fb43c9835ba95bc;
global KAT_ROOT: Field = 0x245f96b774e01bb526f16955f17b96385e41b1bf7ee16872820a5023b27b0bb2;
global KAT_MAKER_RECEIVED_LEAF: Field =
    0x2586ebf8b31ac831d188fa6d16908c4d0790fd3d252743925c6cde2aea50c7a0;
global KAT_MAKER_CHANGE_LEAF: Field =
    0x2d15c2695041cd27811aa500126dd4d4268050a20779cd6c404e6139afa5f850;
global KAT_MAKER_CHANGE_CT_0: Field =
    0x2b018b4a3fb3e095da6a4a447985aced4f25344c00689d62d7e0a0eb1cf50400;
