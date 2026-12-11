use crate::main;
use ::fixtures::{MAKER_BOUND, MAKER_FEE, SWAP_EPHS, SwapSide, TAKER_BOUND, TAKER_FEE, TAKER_NONCE};
use ::kage_lib::{
    FeeLeg, INTENT_OUT_LEN, INTENT_PI_LEN, INTENT_PROOF_LEN, INTENT_VK_LEN, Payee, PREFIX_LEN,
};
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
        t.owner_tag,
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

fn fee(asset: Field, value: u128, eph: Field) -> FeeLeg {
    FeeLeg {
        note: fixtures::swap_fee_note(asset, value, eph),
        eph,
        payee: Payee {
            is_account: false,
            ak: fixtures::solver_ak(),
            handle: 0,
            nk_x: fixtures::solver_nk_x(),
            owner_tag: fixtures::SOLVER_TAG,
            view: fixtures::solver_view(),
        },
    }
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
        fee(fixtures::ASSET, TAKER_FEE, SWAP_EPHS[4]),
        mk.note_in,
        mk.ak,
        mk.nk,
        mk.owner_tag,
        mk.ks,
        c,
        mk.index,
        mk.path,
        mk.r,
        mk.z,
        MAKER_MIN,
        MAKER_SALT,
        fee(fixtures::SWAP_WANT, MAKER_FEE, SWAP_EPHS[5]),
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
    assert(out[6] == fixtures::solver_view().x);
    assert(out[7] == KAT_TAKER_FEE_CEK_WRAP);
    assert(out[8] == fixtures::solver_view().x);
    assert(out[9] == KAT_MAKER_FEE_CEK_WRAP);
    assert(out[10] == KAT_TAKER_NF);
    assert(out[11] == fixtures::swap_nullifier(mk));
    assert(out[11] == KAT_MAKER_NF);
    assert(out[12] == KAT_ROOT);
    assert(out[27] == mk.out_a.leaf());
    assert(out[27] == KAT_MAKER_RECEIVED_LEAF);
    assert(out[34] == KAT_MAKER_CHANGE_LEAF);
    assert(out[36] == KAT_MAKER_CHANGE_CT_0);
    assert(out[41] == KAT_TAKER_FEE_LEAF);
    assert(out[43] == KAT_TAKER_FEE_CT_0);
    assert(out[48] == KAT_MAKER_FEE_LEAF);
    assert(out[50] == KAT_MAKER_FEE_CT_0);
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

#[test(should_fail_with = "value not conserved")]
fn rejects_a_maker_that_keeps_one_unit_more() {
    let mut mk = fixtures::swap_maker();
    mk.out_a.value = 59;
    let m = message::swap_settle(
        fixtures::swap_nullifier(mk),
        mk.out_a.leaf(),
        mk.out_b.leaf(),
        MAKER_BOUND,
    );
    let _ = run(fixtures::swap_sign_maker(mk, m));
}

global KAT_TAKER_TERMS: Field = 0x28abb7867d04f8b4c1a9244cc15c4e73f7ede820bdb07e5ddb1241cd05660007;
global KAT_MAKER_TERMS: Field = 0x05256288e1aeb6b74b78a7aacd64bea4a040fb7ff962b19de16a554e6b09ad1c;
global KAT_TAKER_NF: Field = 0x03f3c44a2b70b4e554157c4098e0ff5b01c90d76d61826adec6ba5a6def561c6;
global KAT_MAKER_NF: Field = 0x0eae61db45406d54e82d87ea85687a522d0a7fa280599a292fb43c9835ba95bc;
global KAT_ROOT: Field = 0x0248de6e06a9770e338a4fc6c731e7f19c0bb15b8e3d8f30913f8dd8b9b0241a;
global KAT_MAKER_RECEIVED_LEAF: Field =
    0x1f2c1c316e16a527b69e6daae5eb141be1f3f5fef49131ccc392a17ad50226dd;
global KAT_MAKER_CHANGE_LEAF: Field =
    0x142679ffbe99ea022ec18c969081a20a7602e846fd3b6d4128ec493c0cc17af2;
global KAT_MAKER_CHANGE_CT_0: Field =
    0x191a20c533302977ab8bcba67f97e225107b3b85d2d4bcd895ed8f44a65b6d39;
global KAT_TAKER_FEE_CEK_WRAP: Field =
    0x285698a660c4b52db8dae87ffc2b9f249e3e18c870c1cd8ce1f91e47a70ff478;
global KAT_MAKER_FEE_CEK_WRAP: Field =
    0x1bd06ab35725b74e5461ca26905bdd07422dc4add333c6e419fd9fa7bf1df2a9;
global KAT_TAKER_FEE_LEAF: Field =
    0x0f8eb8b730e5fb26db595516eb48f840e295b3d24558b34cd616fba857784a53;
global KAT_TAKER_FEE_CT_0: Field =
    0x1aa487944e21c4ff01e45600a6cb4677617f69bc83dede7da3962bef3c8b52d2;
global KAT_MAKER_FEE_LEAF: Field =
    0x14e3a6e6cb570fc5f0d6bfdac31c4350b3b6e3e9ba6ed673be750b9cebb45078;
global KAT_MAKER_FEE_CT_0: Field =
    0x280572a2b1690d744140b35718c9569ad3ef7519abf710136b12558057e95039;
