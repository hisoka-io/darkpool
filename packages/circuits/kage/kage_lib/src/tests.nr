use crate::{
    FeeLeg, intent, INTENT_OUT_LEN, INTENT_PI_LEN, Payee, PREFIX_LEN, settle, SETTLE_OUT_LEN, terms,
    unpack_intent,
};
use ::fixtures::{
    MAKER_BOUND, MAKER_FEE, MAKER_NK, MAKER_NONCE, SOLVER_VIEW, SWAP_EPHS, SWAP_WANT, SwapSide,
    TAKER_BOUND, TAKER_FEE, TAKER_NONCE,
};
use ::shared::{grumpkin, keys, message, mint, sponge, tags};

global WANT: Field = SWAP_WANT;
global TAKER_INDEX: Field = 0;
global MAKER_INDEX: Field = 1;
global EPH_TC: Field = SWAP_EPHS[0];
global EPH_TR: Field = SWAP_EPHS[1];
global EPH_MR: Field = SWAP_EPHS[2];
global EPH_MC: Field = SWAP_EPHS[3];
global EPH_TF: Field = SWAP_EPHS[4];
global EPH_MF: Field = SWAP_EPHS[5];
global TAKER_MIN: u128 = 45;
global MAKER_MIN: u128 = 55;
global TAKER_SALT: Field = 0x5a17a;
global MAKER_SALT: Field = 0x5a17b;
global BLIND_C: Field = 0x0c01;
global BLIND_R: Field = 0x0c02;

fn maker_owner() -> Field {
    fixtures::maker_owner()
}

fn path_with(sibling: Field) -> [Field; ::shared::TREE_DEPTH] {
    fixtures::path_with(sibling)
}

fn output(
    asset: Field,
    value: u128,
    owner: Field,
    index: Field,
    eph: Field,
) -> ::shared::note::Note {
    fixtures::swap_output(asset, value, owner, index, eph)
}

fn taker_unsigned() -> SwapSide {
    fixtures::swap_taker()
}

fn maker_unsigned() -> SwapSide {
    fixtures::swap_maker()
}

fn nf(s: SwapSide) -> Field {
    fixtures::swap_nullifier(s)
}

fn taker_signed(t: SwapSide) -> SwapSide {
    let m = message::swap_intent(nf(t), t.out_a.leaf(), t.out_b.leaf(), TAKER_BOUND);
    fixtures::swap_sign_unit(t, m, TAKER_NONCE)
}

fn maker_signed(mk: SwapSide) -> SwapSide {
    let m = message::swap_settle(nf(mk), mk.out_a.leaf(), mk.out_b.leaf(), MAKER_BOUND);
    fixtures::swap_sign_maker(mk, m)
}

fn run_intent(t: SwapSide, give_value: u128) -> [Field; INTENT_OUT_LEN] {
    intent(
        TAKER_BOUND,
        fixtures::TIME_WORD,
        fixtures::ks_root(),
        fixtures::compliance_pk(),
        t.note_in,
        t.ak,
        t.nk,
        t.owner_tag,
        t.ks,
        fixtures::compliance_pk(),
        t.index,
        t.path,
        t.r,
        t.z,
        give_value,
        t.out_a,
        t.eph_a,
        t.blind_a,
        t.out_b,
        t.eph_b,
        t.blind_b,
    )
}

fn intent_words(out: [Field; INTENT_OUT_LEN]) -> [Field; INTENT_PI_LEN] {
    let c = fixtures::compliance_pk();
    let prefix: [Field; PREFIX_LEN] =
        [TAKER_BOUND, fixtures::TIME_WORD, fixtures::ks_root(), fixtures::HOOK_ROOT, c.x, c.y];
    let mut w = [0; INTENT_PI_LEN];
    for i in 0..PREFIX_LEN {
        w[i] = prefix[i];
    }
    for i in 0..INTENT_OUT_LEN {
        w[PREFIX_LEN + i] = out[i];
    }
    w
}

fn honest_intent() -> [Field; INTENT_PI_LEN] {
    intent_words(run_intent(taker_signed(taker_unsigned()), 60))
}

fn solver() -> Payee {
    Payee {
        is_account: false,
        ak: fixtures::solver_ak(),
        handle: 0,
        nk_x: fixtures::solver_nk_x(),
        owner_tag: fixtures::SOLVER_TAG,
        view: fixtures::solver_view(),
    }
}

fn fee(asset: Field, value: u128, eph: Field) -> FeeLeg {
    FeeLeg { note: fixtures::swap_fee_note(asset, value, eph), eph, payee: solver() }
}

fn taker_fee() -> FeeLeg {
    fee(fixtures::ASSET, TAKER_FEE, EPH_TF)
}

fn maker_fee() -> FeeLeg {
    fee(WANT, MAKER_FEE, EPH_MF)
}

// The terms each side signs in the honest fixture: the taker gives 60 of ASSET (fee 2), the maker 53 of WANT (fee 3).
fn honest_taker_terms() -> Field {
    terms(
        fixtures::ASSET,
        60,
        WANT,
        TAKER_MIN,
        TAKER_FEE,
        fixtures::solver_owner(),
        fixtures::solver_view().x,
        TAKER_SALT,
    )
}

fn honest_maker_terms() -> Field {
    terms(
        WANT,
        53,
        fixtures::ASSET,
        MAKER_MIN,
        MAKER_FEE,
        fixtures::solver_owner(),
        fixtures::solver_view().x,
        MAKER_SALT,
    )
}

fn run_settle_with(
    words: [Field; INTENT_PI_LEN],
    mk: SwapSide,
    taker_min: u128,
    maker_min: u128,
) -> [Field; SETTLE_OUT_LEN] {
    run_settle_fees(words, mk, taker_min, maker_min, taker_fee(), maker_fee())
}

fn run_settle_fees(
    words: [Field; INTENT_PI_LEN],
    mk: SwapSide,
    taker_min: u128,
    maker_min: u128,
    taker_fee: FeeLeg,
    maker_fee: FeeLeg,
) -> [Field; SETTLE_OUT_LEN] {
    settle(
        MAKER_BOUND,
        fixtures::TIME_WORD,
        fixtures::ks_root(),
        fixtures::compliance_pk(),
        words,
        taker_min,
        TAKER_SALT,
        taker_fee,
        mk.note_in,
        mk.ak,
        mk.nk,
        mk.owner_tag,
        mk.ks,
        fixtures::compliance_pk(),
        mk.index,
        mk.path,
        mk.r,
        mk.z,
        maker_min,
        MAKER_SALT,
        maker_fee,
        mk.out_a,
        mk.eph_a,
        mk.blind_a,
        mk.out_b,
        mk.eph_b,
        mk.blind_b,
    )
}

fn run_settle(mk: SwapSide) -> [Field; SETTLE_OUT_LEN] {
    run_settle_with(honest_intent(), mk, TAKER_MIN, MAKER_MIN)
}

// A maker side whose two outputs hold `received` of ASSET and `change` of WANT, re-signed by the caller.
fn maker_with(received: u128, change: u128) -> SwapSide {
    let mut mk = maker_unsigned();
    mk.out_a = output(
        fixtures::ASSET,
        received,
        maker_owner(),
        MAKER_INDEX,
        EPH_MR,
    );
    mk.out_b = output(WANT, change, maker_owner(), MAKER_INDEX, EPH_MC);
    mk
}

fn output_at(out: [Field; SETTLE_OUT_LEN], n: u32) -> (Field, Field, [Field; 5]) {
    let at = 13 + 7 * n;
    (out[at], out[at + 1], [out[at + 2], out[at + 3], out[at + 4], out[at + 5], out[at + 6]])
}

#[test]
fn a_swap_settles_and_conserves_each_asset() {
    let t = taker_unsigned();
    let mk = maker_unsigned();
    let out = run_settle(maker_signed(mk));
    assert(out[0] == TAKER_BOUND);
    assert(out[1] == fixtures::TIME_WORD);
    assert(out[2] == fixtures::ks_root());
    assert(out[3] == fixtures::HOOK_ROOT);
    assert(out[10] == nf(t));
    assert(out[11] == nf(mk));
    let notes = [t.out_a, t.out_b, mk.out_a, mk.out_b, taker_fee().note, maker_fee().note];
    for n in 0..6 {
        let (leaf, _, _) = output_at(out, n);
        assert(leaf == notes[n].leaf());
    }
    // give asset: taker in == taker change + maker received + taker fee; want asset: maker in == taker received +
    // maker change + maker fee
    assert(t.note_in.value == t.out_a.value + mk.out_a.value + TAKER_FEE);
    assert(mk.note_in.value == t.out_b.value + mk.out_b.value + MAKER_FEE);
    assert((t.out_a.asset_id == t.note_in.asset_id) & (mk.out_a.asset_id == t.note_in.asset_id));
    assert((t.out_b.asset_id == mk.note_in.asset_id) & (mk.out_b.asset_id == mk.note_in.asset_id));
}

// Each party receives exactly what the other gives net of the giver's fee; the surplus over its minimum (5 and 3 here)
// stays with the receiver, and the terms commitments name those minimums.
#[test]
fn surplus_stays_with_the_receiving_party() {
    let out = run_settle(maker_signed(maker_unsigned()));
    assert(out[4] == honest_taker_terms());
    assert(out[5] == honest_maker_terms());
    let at_min = run_settle_with(honest_intent(), maker_signed(maker_unsigned()), 50, 58);
    let owner = fixtures::solver_owner();
    let tag = fixtures::solver_view().x;
    assert(
        at_min[4]
            == terms(
                fixtures::ASSET,
                60,
                WANT,
                50,
                TAKER_FEE,
                owner,
                tag,
                TAKER_SALT,
            ),
    );
    assert(
        at_min[5]
            == terms(
                WANT,
                53,
                fixtures::ASSET,
                58,
                MAKER_FEE,
                owner,
                tag,
                MAKER_SALT,
            ),
    );
}

#[test]
fn compliance_opens_all_six_outputs() {
    let t = taker_unsigned();
    let mk = maker_unsigned();
    let out = run_settle(maker_signed(mk));
    let notes = [t.out_a, t.out_b, mk.out_a, mk.out_b, taker_fee().note, maker_fee().note];
    let ephs = [EPH_TC, EPH_TR, EPH_MR, EPH_MC, EPH_TF, EPH_MF];
    let nk_xs = [
        grumpkin::fixed_base(fixtures::SPENDER_NK).x,
        grumpkin::fixed_base(fixtures::SPENDER_NK).x,
        grumpkin::fixed_base(MAKER_NK).x,
        grumpkin::fixed_base(MAKER_NK).x,
        fixtures::solver_nk_x(),
        fixtures::solver_nk_x(),
    ];
    for n in 0..6 {
        let (leaf, eph_x, ct) = output_at(out, n);
        assert(eph_x == grumpkin::fixed_base(ephs[n]).x);
        let _ = fixtures::assert_compliance_opens(
            notes[n],
            nk_xs[n],
            fixtures::eph_pub_other_root(ephs[n]),
            leaf,
            ct,
        );
    }
}

#[test]
fn terms_commit_to_every_word() {
    let (o, g) = (fixtures::solver_owner(), fixtures::solver_view().x);
    let base = terms(fixtures::ASSET, 60, WANT, 45, 2, o, g, TAKER_SALT);
    assert(base == KAT_TERMS);
    assert(base != terms(fixtures::ASSET + 1, 60, WANT, 45, 2, o, g, TAKER_SALT));
    assert(base != terms(fixtures::ASSET, 61, WANT, 45, 2, o, g, TAKER_SALT));
    assert(base != terms(fixtures::ASSET, 60, WANT + 1, 45, 2, o, g, TAKER_SALT));
    assert(base != terms(fixtures::ASSET, 60, WANT, 46, 2, o, g, TAKER_SALT));
    assert(base != terms(fixtures::ASSET, 60, WANT, 45, 3, o, g, TAKER_SALT));
    assert(base != terms(fixtures::ASSET, 60, WANT, 45, 2, o + 1, g, TAKER_SALT));
    assert(base != terms(fixtures::ASSET, 60, WANT, 45, 2, o, g + 1, TAKER_SALT));
    assert(base != terms(fixtures::ASSET, 60, WANT, 45, 2, o, g, TAKER_SALT + 1));
}

#[test]
fn the_intent_words_unpack_in_order() {
    let t = taker_unsigned();
    let i = unpack_intent(honest_intent());
    assert(i.bound == TAKER_BOUND);
    assert(i.nullifier == nf(t));
    assert(i.give_asset == fixtures::ASSET);
    assert(i.want_asset == WANT);
    assert(i.give_value == 60);
    assert(i.received_value == 50);
    assert(i.change.leaf == t.out_a.leaf());
    assert(i.received.leaf == t.out_b.leaf());
    assert(i.received.eph_x == grumpkin::fixed_base(EPH_TR).x);
}

#[test]
fn a_keystore_account_can_take_and_make() {
    let mut t = taker_unsigned();
    t.nk = fixtures::account_nk_d();
    t.ks = fixtures::account_keystore();
    t.owner_tag = fixtures::account_tag();
    t.note_in.owner = fixtures::account_owner();
    t.out_a.owner = fixtures::account_owner_with(BLIND_C);
    t.blind_a = BLIND_C;
    t.out_b.owner = fixtures::account_owner_with(BLIND_R);
    t.blind_b = BLIND_R;
    let mut mk = maker_unsigned();
    mk.path = path_with(t.note_in.leaf());
    let words = intent_words(run_intent(taker_signed(t), 60));
    let out = run_settle_with(words, maker_signed(mk), TAKER_MIN, MAKER_MIN);
    assert(out[10] == nf(t));

    // the account as maker: its input and both outputs under the account, signed with the live key (AK = G)
    let mut a = maker_unsigned();
    a.note_in.owner = fixtures::account_owner();
    a.ak = fixtures::spender_ak();
    a.nk = fixtures::account_nk_d();
    a.ks = fixtures::account_keystore();
    a.owner_tag = fixtures::account_tag();
    a.out_a.owner = fixtures::account_owner_with(BLIND_R);
    a.blind_a = BLIND_R;
    a.out_b.owner = fixtures::account_owner_with(BLIND_C);
    a.blind_b = BLIND_C;
    let mut tk = taker_unsigned();
    tk.path = path_with(a.note_in.leaf());
    let m = message::swap_settle(nf(a), a.out_a.leaf(), a.out_b.leaf(), MAKER_BOUND);
    let out2 = run_settle_with(
        intent_words(run_intent(taker_signed(tk), 60)),
        fixtures::swap_sign_unit(a, m, MAKER_NONCE),
        TAKER_MIN,
        MAKER_MIN,
    );
    assert(out2[11] == nf(a));
}

#[test(should_fail_with = "change asset mismatch")]
fn intent_refuses_change_in_another_asset() {
    let mut t = taker_unsigned();
    t.out_a.asset_id = WANT;
    let _ = run_intent(taker_signed(t), 60);
}

#[test(should_fail_with = "swap assets must differ")]
fn intent_refuses_a_swap_into_the_same_asset() {
    let mut t = taker_unsigned();
    t.out_b.asset_id = fixtures::ASSET;
    let _ = run_intent(taker_signed(t), 60);
}

#[test(should_fail_with = "give value must be non-zero")]
fn intent_refuses_a_zero_give() {
    let mut t = taker_unsigned();
    t.out_a.value = 100;
    let _ = run_intent(taker_signed(t), 0);
}

#[test(should_fail_with = "received value must be non-zero")]
fn intent_refuses_a_zero_receipt() {
    let mut t = taker_unsigned();
    t.out_b.value = 0;
    let _ = run_intent(taker_signed(t), 60);
}

#[test(should_fail_with = "value not conserved")]
fn intent_refuses_inflated_change() {
    let mut t = taker_unsigned();
    t.out_a.value = 41;
    let _ = run_intent(taker_signed(t), 60);
}

#[test(should_fail_with = "outputs must use distinct CEKs")]
fn intent_refuses_a_shared_ephemeral() {
    let mut t = taker_unsigned();
    t.out_b = output(WANT, 50, fixtures::spender_owner(), TAKER_INDEX, EPH_TC);
    t.eph_b = EPH_TC;
    let _ = run_intent(taker_signed(t), 60);
}

#[test(should_fail_with = "swap outputs must return to the spender")]
fn intent_refuses_a_received_output_to_another_owner() {
    let mut t = taker_unsigned();
    t.out_b.owner = maker_owner();
    let _ = run_intent(taker_signed(t), 60);
}

#[test(should_fail_with = "swap outputs must return to the spender")]
fn intent_refuses_change_to_another_owner() {
    let mut t = taker_unsigned();
    t.out_a.owner = maker_owner();
    let _ = run_intent(taker_signed(t), 60);
}

// The spender's own keys under another owner tag name another owner: a swap output keeps the tag its input opened with.
fn self_owner_under_tag(s: SwapSide, owner_tag: Field) -> Field {
    keys::owner(s.ak, grumpkin::fixed_base(s.nk).x, owner_tag)
}

#[test(should_fail_with = "swap outputs must return to the spender")]
fn intent_refuses_a_received_output_under_another_owner_tag() {
    let mut t = taker_unsigned();
    t.out_b.owner = self_owner_under_tag(t, t.owner_tag + 1);
    let _ = run_intent(taker_signed(t), 60);
}

#[test(should_fail_with = "swap outputs must return to the spender")]
fn intent_refuses_change_under_another_owner_tag() {
    let mut t = taker_unsigned();
    t.out_a.owner = self_owner_under_tag(t, t.owner_tag + 1);
    let _ = run_intent(taker_signed(t), 60);
}

#[test(should_fail_with = "received parents not bound to input")]
fn intent_refuses_unbound_received_parents() {
    let mut t = taker_unsigned();
    t.out_b.parents = 0x99;
    let _ = run_intent(taker_signed(t), 60);
}

#[test(should_fail_with = "change parents not bound to input")]
fn intent_refuses_unbound_change_parents() {
    let mut t = taker_unsigned();
    t.out_a.parents = 0x99;
    let _ = run_intent(taker_signed(t), 60);
}

#[test(should_fail_with = "spend signature invalid")]
fn intent_refuses_a_receipt_changed_after_signing() {
    let mut t = taker_signed(taker_unsigned());
    t.out_b.value = 51;
    let _ = run_intent(t, 60);
}

#[test(should_fail_with = "spend signature invalid")]
fn intent_refuses_a_signature_under_a_split_message() {
    let t = taker_unsigned();
    let m = message::split(nf(t), t.out_a.leaf(), t.out_b.leaf(), TAKER_BOUND);
    let _ = run_intent(fixtures::swap_sign_unit(t, m, TAKER_NONCE), 60);
}

#[test(should_fail_with = "input carries a rule this circuit does not enforce")]
fn intent_refuses_a_rule_on_the_input() {
    let mut t = taker_unsigned();
    t.note_in.conditions_hash = fixtures::timelock_rule();
    let _ = run_intent(taker_signed(t), 60);
}

#[test(should_fail_with = "output rule slot must be zero")]
fn intent_refuses_a_rule_on_the_received_output() {
    let mut t = taker_unsigned();
    t.out_b.conditions_hash = fixtures::timelock_rule();
    let _ = run_intent(taker_signed(t), 60);
}

#[test(should_fail_with = "spender does not own this note")]
fn intent_refuses_a_foreign_nullifier_key() {
    let mut t = taker_unsigned();
    t.nk = MAKER_NK;
    let _ = run_intent(taker_signed(t), 60);
}

#[test(should_fail_with = "key not authorised by the keystore")]
fn intent_refuses_a_key_outside_the_account_leaf() {
    let mut t = taker_unsigned();
    t.nk = fixtures::account_nk_d();
    t.ks = fixtures::account_keystore();
    t.owner_tag = fixtures::account_tag();
    t.note_in.owner = keys::account_owner(
        keys::handle(fixtures::account_id(), fixtures::ACCOUNT_BLIND),
        grumpkin::fixed_base(fixtures::account_nk_d()).x,
        fixtures::account_tag(),
    );
    t.ak = fixtures::maker_ak();
    t.out_a.owner = fixtures::account_owner_with(BLIND_C);
    t.blind_a = BLIND_C;
    t.out_b.owner = fixtures::account_owner_with(BLIND_R);
    t.blind_b = BLIND_R;
    let _ = run_intent(t, 60);
}

#[test(should_fail_with = "input carries a rule this circuit does not enforce")]
fn settle_refuses_a_rule_on_the_maker_input() {
    let mut mk = maker_unsigned();
    mk.note_in.conditions_hash = fixtures::timelock_rule();
    let mut t = taker_unsigned();
    t.path = path_with(mk.note_in.leaf());
    let words = intent_words(run_intent(taker_signed(t), 60));
    let _ = run_settle_with(words, maker_signed(mk), TAKER_MIN, MAKER_MIN);
}

#[test(should_fail_with = "output rule slot must be zero")]
fn settle_refuses_a_rule_on_the_maker_received_output() {
    let mut mk = maker_unsigned();
    mk.out_a.conditions_hash = fixtures::timelock_rule();
    let _ = run_settle(maker_signed(mk));
}

#[test(should_fail_with = "value not conserved")]
fn settle_refuses_a_maker_receipt_above_the_give_net_of_the_fee() {
    let mut mk = maker_unsigned();
    mk.out_a.value = 59;
    let _ = run_settle(maker_signed(mk));
}

#[test(should_fail_with = "value not conserved")]
fn settle_refuses_a_maker_receipt_below_the_give_net_of_the_fee() {
    let mut mk = maker_unsigned();
    mk.out_a.value = 57;
    let _ = run_settle(maker_signed(mk));
}

#[test(should_fail_with = "value not conserved")]
fn settle_refuses_maker_change_above_what_is_left() {
    let mut mk = maker_unsigned();
    mk.out_b.value = 28;
    let _ = run_settle(maker_signed(mk));
}

#[test(should_fail_with = "value not conserved")]
fn settle_refuses_maker_change_below_what_is_left() {
    let mut mk = maker_unsigned();
    mk.out_b.value = 26;
    let _ = run_settle(maker_signed(mk));
}

#[test(should_fail_with = "taker receives less than its minimum return")]
fn settle_refuses_a_taker_minimum_above_its_receipt() {
    let _ = run_settle_with(
        honest_intent(),
        maker_signed(maker_unsigned()),
        51,
        MAKER_MIN,
    );
}

#[test(should_fail_with = "maker receives less than its minimum return")]
fn settle_refuses_a_maker_minimum_above_its_receipt() {
    let _ = run_settle_with(
        honest_intent(),
        maker_signed(maker_unsigned()),
        TAKER_MIN,
        59,
    );
}

// A solver that builds the maker side cannot route the taker's give to itself: every maker output must carry the
// maker's own owner.
#[test(should_fail_with = "swap outputs must return to the spender")]
fn settle_refuses_a_maker_receipt_to_a_third_owner() {
    let mut mk = maker_unsigned();
    mk.out_a.owner = fixtures::payee_owner();
    let _ = run_settle(maker_signed(mk));
}

#[test(should_fail_with = "swap outputs must return to the spender")]
fn settle_refuses_maker_change_to_a_third_owner() {
    let mut mk = maker_unsigned();
    mk.out_b.owner = fixtures::payee_owner();
    let _ = run_settle(maker_signed(mk));
}

#[test(should_fail_with = "swap outputs must return to the spender")]
fn settle_refuses_a_maker_receipt_under_another_owner_tag() {
    let mut mk = maker_unsigned();
    mk.out_a.owner = self_owner_under_tag(mk, mk.owner_tag + 1);
    let _ = run_settle(maker_signed(mk));
}

#[test(should_fail_with = "swap outputs must return to the spender")]
fn settle_refuses_maker_change_under_another_owner_tag() {
    let mut mk = maker_unsigned();
    mk.out_b.owner = self_owner_under_tag(mk, mk.owner_tag + 1);
    let _ = run_settle(maker_signed(mk));
}

#[test(should_fail_with = "received parents not bound to input")]
fn settle_refuses_unbound_maker_received_parents() {
    let mut mk = maker_unsigned();
    mk.out_a.parents = 0x99;
    let _ = run_settle(maker_signed(mk));
}

#[test(should_fail_with = "change parents not bound to input")]
fn settle_refuses_unbound_maker_change_parents() {
    let mut mk = maker_unsigned();
    mk.out_b.parents = 0x99;
    let _ = run_settle(maker_signed(mk));
}

#[test(should_fail_with = "maker input is not the taker's want asset")]
fn settle_refuses_a_maker_input_in_another_asset() {
    let mut mk = maker_unsigned();
    mk.note_in.asset_id = WANT + 1;
    let mut t = taker_unsigned();
    t.path = path_with(mk.note_in.leaf());
    let words = intent_words(run_intent(taker_signed(t), 60));
    let _ = run_settle_with(words, maker_signed(mk), TAKER_MIN, MAKER_MIN);
}

#[test(should_fail_with = "maker received asset mismatch")]
fn settle_refuses_a_maker_receipt_in_another_asset() {
    let mut mk = maker_unsigned();
    mk.out_a.asset_id = WANT;
    let _ = run_settle(maker_signed(mk));
}

#[test(should_fail_with = "maker change asset mismatch")]
fn settle_refuses_maker_change_in_another_asset() {
    let mut mk = maker_unsigned();
    mk.out_b.asset_id = fixtures::ASSET;
    let _ = run_settle(maker_signed(mk));
}

#[test(should_fail_with = "both inputs must open under one root")]
fn settle_refuses_inputs_under_two_roots() {
    let mut mk = maker_unsigned();
    mk.path = path_with(0x5151);
    let _ = run_settle(maker_signed(mk));
}

#[test(should_fail_with = "compliance key differs between the two sides")]
fn settle_refuses_an_intent_under_another_compliance_key() {
    let mut words = honest_intent();
    let other = grumpkin::fixed_base(0x0c0ffef);
    words[4] = other.x;
    words[5] = other.y;
    let _ = run_settle_with(words, maker_signed(maker_unsigned()), TAKER_MIN, MAKER_MIN);
}

#[test(should_fail_with = "a note cannot swap with itself")]
fn settle_refuses_one_nullifier_on_both_sides() {
    let mk = maker_signed(maker_unsigned());
    let mut words = honest_intent();
    words[PREFIX_LEN] = nf(mk);
    let _ = run_settle_with(words, mk, TAKER_MIN, MAKER_MIN);
}

#[test(should_fail_with = "output ephemerals must be distinct")]
fn settle_refuses_a_maker_output_on_a_taker_ephemeral() {
    let mut mk = maker_unsigned();
    mk.out_a = output(fixtures::ASSET, 58, maker_owner(), MAKER_INDEX, EPH_TR);
    mk.eph_a = EPH_TR;
    let _ = run_settle(maker_signed(mk));
}

#[test(should_fail_with = "output ephemerals must be distinct")]
fn settle_refuses_maker_change_on_a_taker_ephemeral() {
    let mut mk = maker_unsigned();
    mk.out_b = output(WANT, 27, maker_owner(), MAKER_INDEX, EPH_TC);
    mk.eph_b = EPH_TC;
    let _ = run_settle(maker_signed(mk));
}

#[test(should_fail_with = "outputs must use distinct CEKs")]
fn settle_refuses_a_shared_maker_ephemeral() {
    let mut mk = maker_unsigned();
    mk.out_b = output(WANT, 27, maker_owner(), MAKER_INDEX, EPH_MR);
    mk.eph_b = EPH_MR;
    let _ = run_settle(maker_signed(mk));
}

#[test(should_fail_with = "intent give value exceeds u128")]
fn settle_refuses_an_intent_give_word_above_u128() {
    let mut words = honest_intent();
    words[PREFIX_LEN + 4] = 0x100000000000000000000000000000000 + 60;
    let _ = run_settle_with(words, maker_signed(maker_unsigned()), TAKER_MIN, MAKER_MIN);
}

#[test(should_fail_with = "intent received value exceeds u128")]
fn settle_refuses_an_intent_receipt_word_above_u128() {
    let mut words = honest_intent();
    words[PREFIX_LEN + 5] = 0x100000000000000000000000000000000 + 50;
    let _ = run_settle_with(words, maker_signed(maker_unsigned()), TAKER_MIN, MAKER_MIN);
}

#[test(should_fail_with = "spend signature invalid")]
fn settle_refuses_a_maker_signature_under_another_bound() {
    let mk = maker_unsigned();
    let m = message::swap_settle(nf(mk), mk.out_a.leaf(), mk.out_b.leaf(), TAKER_BOUND);
    let _ = run_settle(fixtures::swap_sign_maker(mk, m));
}

#[test(should_fail_with = "spend signature invalid")]
fn settle_refuses_a_maker_signature_under_the_intent_message() {
    let mk = maker_unsigned();
    let m = message::swap_intent(nf(mk), mk.out_a.leaf(), mk.out_b.leaf(), MAKER_BOUND);
    let _ = run_settle(fixtures::swap_sign_maker(mk, m));
}

#[test(should_fail_with = "spender does not own this note")]
fn settle_refuses_a_foreign_maker_nullifier_key() {
    let mut mk = maker_unsigned();
    mk.nk = fixtures::SPENDER_NK;
    let _ = run_settle(maker_signed(mk));
}

// The solver opens its fee notes from public words alone: the tag names its view key, the view key unwraps the CEK
// from cek_wrap, and the CEK and leaf open the five head words.
#[test]
fn the_payee_opens_both_fee_notes_from_the_settle_words() {
    let out = run_settle(maker_signed(maker_unsigned()));
    let notes = [taker_fee().note, maker_fee().note];
    let ephs = [EPH_TF, EPH_MF];
    for n in 0..2 {
        assert(out[6 + 2 * n] == fixtures::solver_view().x);
        let (leaf, eph_x, ct) = output_at(out, 4 + n);
        assert(eph_x == grumpkin::fixed_base(ephs[n]).x);
        let eph_pub = fixtures::eph_pub_other_root(ephs[n]);
        let cek = mint::unwrap_cek(out[7 + 2 * n], SOLVER_VIEW, eph_pub.x, eph_pub.y);
        assert(keys::psi(cek) == notes[n].psi);
        let pt = sponge::decrypt(tags::ENC, cek, leaf, ct);
        let head = notes[n].packed_head();
        assert((pt[0] == head[0]) & (pt[1] == head[1]));
        assert(pt[3] == fixtures::solver_owner());
        assert(pt[4] == fixtures::solver_nk_x());
        assert(notes[n].leaf() == leaf);
    }
}

// Each fee note's discovery word is its own payee's view key x, in statement order (taker's, then maker's).
#[test]
fn each_fee_note_carries_its_own_payees_tag() {
    let mut f = maker_fee();
    f.payee.ak = fixtures::maker_ak();
    f.payee.nk_x = grumpkin::fixed_base(MAKER_NK).x;
    f.payee.owner_tag = fixtures::MAKER_TAG;
    f.payee.view = grumpkin::fixed_base(SOLVER_VIEW + 1);
    f.note.owner = maker_owner();
    let out = run_settle_fees(
        honest_intent(),
        maker_signed(maker_unsigned()),
        TAKER_MIN,
        MAKER_MIN,
        taker_fee(),
        f,
    );
    assert(out[6] == fixtures::solver_view().x);
    assert(out[8] == grumpkin::fixed_base(SOLVER_VIEW + 1).x);
}

// A maker that pays the taker's fee to someone else, or less of it, or none, still proves a settle, but the taker
// terms word it exposes is no longer the one the taker signed, so the module refuses it.
#[test]
fn a_redirected_taker_fee_moves_the_taker_terms() {
    let mut f = taker_fee();
    f.payee.ak = fixtures::maker_ak();
    f.payee.nk_x = grumpkin::fixed_base(MAKER_NK).x;
    f.payee.owner_tag = fixtures::MAKER_TAG;
    f.note.owner = maker_owner();
    let out = run_settle_fees(
        honest_intent(),
        maker_signed(maker_unsigned()),
        TAKER_MIN,
        MAKER_MIN,
        f,
        maker_fee(),
    );
    assert(out[4] != honest_taker_terms());
    assert(out[4] != run_settle(maker_signed(maker_unsigned()))[4]);
    assert(out[5] == honest_maker_terms());
}

#[test]
fn a_taker_fee_paid_under_another_view_key_moves_the_taker_terms() {
    let mut f = taker_fee();
    f.payee.view = grumpkin::fixed_base(SOLVER_VIEW + 1);
    let out = run_settle_fees(
        honest_intent(),
        maker_signed(maker_unsigned()),
        TAKER_MIN,
        MAKER_MIN,
        f,
        maker_fee(),
    );
    assert(out[4] != honest_taker_terms());
    assert(out[4] != run_settle(maker_signed(maker_unsigned()))[4]);
}

#[test]
fn a_reduced_or_dropped_taker_fee_moves_the_taker_terms() {
    let honest = run_settle(maker_signed(maker_unsigned()));
    for cut in 1..3 {
        let mk = maker_with(58 + cut as u128, 27);
        let out = run_settle_fees(
            honest_intent(),
            maker_signed(mk),
            TAKER_MIN,
            MAKER_MIN,
            fee(fixtures::ASSET, TAKER_FEE - cut as u128, EPH_TF),
            maker_fee(),
        );
        assert(out[4] != honest_taker_terms());
        assert(out[4] != honest[4]);
        assert(out[5] == honest_maker_terms());
    }
}

#[test]
fn a_reduced_or_dropped_maker_fee_moves_the_maker_terms() {
    let honest = run_settle(maker_signed(maker_unsigned()));
    for cut in 1..4 {
        let mk = maker_with(58, 27 + cut as u128);
        let out = run_settle_fees(
            honest_intent(),
            maker_signed(mk),
            TAKER_MIN,
            MAKER_MIN,
            taker_fee(),
            fee(WANT, MAKER_FEE - cut as u128, EPH_MF),
        );
        assert(out[4] == honest_taker_terms());
        assert(out[5] != honest_maker_terms());
        assert(out[5] != honest[5]);
    }
}

#[test(should_fail_with = "payment owner is not the payee's")]
fn settle_refuses_a_fee_note_owned_by_someone_other_than_its_payee() {
    let mut f = taker_fee();
    f.note.owner = maker_owner();
    let _ = run_settle_fees(
        honest_intent(),
        maker_signed(maker_unsigned()),
        TAKER_MIN,
        MAKER_MIN,
        f,
        maker_fee(),
    );
}

// A fee leg under a zero tag is refused even when its owner is computed under that zero tag.
#[test(should_fail_with = "owner tag must be non-zero")]
fn settle_refuses_a_fee_leg_with_a_zero_owner_tag() {
    let mut f = taker_fee();
    f.payee.owner_tag = 0;
    f.note.owner = keys::owner(fixtures::solver_ak(), fixtures::solver_nk_x(), 0);
    let _ = run_settle_fees(
        honest_intent(),
        maker_signed(maker_unsigned()),
        TAKER_MIN,
        MAKER_MIN,
        f,
        maker_fee(),
    );
}

// A fee minted to the solver's keys under a tag the maker chose proves, but the terms word of that leg's party moves,
// so the module refuses the settlement.
#[test]
fn a_fee_under_a_planted_owner_tag_moves_its_partys_terms() {
    let honest = run_settle(maker_signed(maker_unsigned()));
    let planted = fixtures::SOLVER_TAG + 1;
    let planted_owner = keys::owner(fixtures::solver_ak(), fixtures::solver_nk_x(), planted);
    let mut tf = taker_fee();
    tf.payee.owner_tag = planted;
    tf.note.owner = planted_owner;
    let out = run_settle_fees(
        honest_intent(),
        maker_signed(maker_unsigned()),
        TAKER_MIN,
        MAKER_MIN,
        tf,
        maker_fee(),
    );
    assert(out[4] != honest_taker_terms());
    assert(out[4] != honest[4]);
    assert(out[5] == honest[5]);
    let mut mf = maker_fee();
    mf.payee.owner_tag = planted;
    mf.note.owner = planted_owner;
    let out = run_settle_fees(
        honest_intent(),
        maker_signed(maker_unsigned()),
        TAKER_MIN,
        MAKER_MIN,
        taker_fee(),
        mf,
    );
    assert(out[4] == honest[4]);
    assert(out[5] != honest_maker_terms());
    assert(out[5] != honest[5]);
}

#[test(should_fail_with = "taker fee asset mismatch")]
fn settle_refuses_a_taker_fee_in_another_asset() {
    let _ = run_settle_fees(
        honest_intent(),
        maker_signed(maker_unsigned()),
        TAKER_MIN,
        MAKER_MIN,
        fee(WANT, TAKER_FEE, EPH_TF),
        maker_fee(),
    );
}

#[test(should_fail_with = "maker fee asset mismatch")]
fn settle_refuses_a_maker_fee_in_another_asset() {
    let _ = run_settle_fees(
        honest_intent(),
        maker_signed(maker_unsigned()),
        TAKER_MIN,
        MAKER_MIN,
        taker_fee(),
        fee(fixtures::ASSET, MAKER_FEE, EPH_MF),
    );
}

#[test(should_fail_with = "value not conserved")]
fn settle_refuses_a_taker_fee_above_what_the_give_leaves() {
    let _ = run_settle_fees(
        honest_intent(),
        maker_signed(maker_unsigned()),
        TAKER_MIN,
        MAKER_MIN,
        fee(fixtures::ASSET, TAKER_FEE + 1, EPH_TF),
        maker_fee(),
    );
}

#[test(should_fail_with = "value not conserved")]
fn settle_refuses_a_maker_fee_above_what_its_input_leaves() {
    let _ = run_settle_fees(
        honest_intent(),
        maker_signed(maker_unsigned()),
        TAKER_MIN,
        MAKER_MIN,
        taker_fee(),
        fee(WANT, MAKER_FEE + 1, EPH_MF),
    );
}

#[test(should_fail_with = "payment parents must be the hidden sentinel")]
fn settle_refuses_a_fee_note_that_shows_its_parents() {
    let mut f = maker_fee();
    f.note.parents = fixtures::swap_maker().out_b.parents;
    let _ = run_settle_fees(
        honest_intent(),
        maker_signed(maker_unsigned()),
        TAKER_MIN,
        MAKER_MIN,
        taker_fee(),
        f,
    );
}

#[test(should_fail_with = "output ephemerals must be distinct")]
fn settle_refuses_a_taker_fee_on_a_taker_ephemeral() {
    let _ = run_settle_fees(
        honest_intent(),
        maker_signed(maker_unsigned()),
        TAKER_MIN,
        MAKER_MIN,
        fee(fixtures::ASSET, TAKER_FEE, EPH_TR),
        maker_fee(),
    );
}

#[test(should_fail_with = "output ephemerals must be distinct")]
fn settle_refuses_a_fee_on_a_maker_output_ephemeral() {
    let _ = run_settle_fees(
        honest_intent(),
        maker_signed(maker_unsigned()),
        TAKER_MIN,
        MAKER_MIN,
        taker_fee(),
        fee(WANT, MAKER_FEE, EPH_MC),
    );
}

#[test(should_fail_with = "output ephemerals must be distinct")]
fn settle_refuses_two_fees_on_one_ephemeral() {
    let _ = run_settle_fees(
        honest_intent(),
        maker_signed(maker_unsigned()),
        TAKER_MIN,
        MAKER_MIN,
        taker_fee(),
        fee(WANT, MAKER_FEE, EPH_TF),
    );
}

#[test(should_fail_with = "output rule slot must be zero")]
fn settle_refuses_a_rule_on_a_fee_note() {
    let mut f = taker_fee();
    f.note.conditions_hash = fixtures::timelock_rule();
    let _ = run_settle_fees(
        honest_intent(),
        maker_signed(maker_unsigned()),
        TAKER_MIN,
        MAKER_MIN,
        f,
        maker_fee(),
    );
}

global KAT_TERMS: Field = 0x28abb7867d04f8b4c1a9244cc15c4e73f7ede820bdb07e5ddb1241cd05660007;
