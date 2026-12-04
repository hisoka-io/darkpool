use crate::main;
use ::shared::TREE_DEPTH;
use ::shared_v2::{fixtures, grumpkin, keys, message, mint, sponge};
use ::shared_v2::note::{NoteV2, pack_parents, PARENTS_HIDDEN};
use std::embedded_curve_ops::EmbeddedCurvePoint;

global BOUND: Field = 0x0b0b;
global INDEX: Field = 1;
global SIBLING: Field = 0x5151;
global PAYMENT_EPH: Field = 0x0f0f;
global CHANGE_EPH: Field = 0x0e0e;
global NONCE: Field = 0x0d0d;
global INPUT_PSI: Field = 0x0a11ce;
// "hi" as a type-1 (UTF-8 text) memo: byte 0 is the memo type.
global MEMO: [Field; 2] = [0x1686900000000000000000000000000000000000000000000000000000000, 0];

struct Witness {
    bound: Field,
    cx: Field,
    cy: Field,
    old: NoteV2,
    ak: EmbeddedCurvePoint,
    nk: Field,
    c_mint: EmbeddedCurvePoint,
    index: Field,
    path: [Field; TREE_DEPTH],
    r: EmbeddedCurvePoint,
    z: Field,
    payee_ak: EmbeddedCurvePoint,
    payee_nk_x: Field,
    payee_view: EmbeddedCurvePoint,
    payment: NoteV2,
    payment_eph: Field,
    memo: [Field; 2],
    change: NoteV2,
    change_eph: Field,
}

fn unsigned(payment_value: u128) -> Witness {
    let c = fixtures::compliance_pk();
    let owner = fixtures::spender_owner();
    let payee_owner = keys::owner(fixtures::payee_ak(), fixtures::payee_nk_x());
    let mut path: [Field; TREE_DEPTH] = [0; TREE_DEPTH];
    path[0] = SIBLING;
    Witness {
        bound: BOUND,
        cx: c.x,
        cy: c.y,
        old: fixtures::note(100, owner, INPUT_PSI, 0, c.x),
        ak: fixtures::spender_ak(),
        nk: fixtures::SPENDER_NK,
        c_mint: c,
        index: INDEX,
        path,
        r: c,
        z: 0,
        payee_ak: fixtures::payee_ak(),
        payee_nk_x: fixtures::payee_nk_x(),
        payee_view: fixtures::payee_view(),
        payment: fixtures::output_note(payment_value, payee_owner, PARENTS_HIDDEN, PAYMENT_EPH),
        payment_eph: PAYMENT_EPH,
        memo: MEMO,
        change: fixtures::output_note(
            100 - payment_value,
            owner,
            pack_parents(INDEX, 0),
            CHANGE_EPH,
        ),
        change_eph: CHANGE_EPH,
    }
}

fn signed(w: Witness) -> Witness {
    let mut s = w;
    let nf = keys::nullifier(w.nk, w.c_mint, w.old.psi, w.index);
    let m = message::transfer(
        nf,
        w.payment.leaf(),
        w.payee_view.x,
        w.memo,
        w.change.leaf(),
        w.bound,
    );
    let (r, z) = fixtures::sign_unit(m, NONCE);
    s.r = r;
    s.z = z;
    s
}

fn honest() -> Witness {
    signed(unsigned(40))
}

fn run(
    w: Witness,
) -> (Field, Field, Field, Field, Field, Field, [Field; 7], Field, Field, [Field; 5]) {
    main(
        w.bound,
        w.cx,
        w.cy,
        w.old,
        w.ak,
        w.nk,
        w.c_mint,
        w.index,
        w.path,
        w.r,
        w.z,
        w.payee_ak,
        w.payee_nk_x,
        w.payee_view,
        w.payment,
        w.payment_eph,
        w.memo,
        w.change,
        w.change_eph,
    )
}

#[test]
fn kat_transfer_v2() {
    let (nf, root, p_leaf, p_eph_x, tag, wrap, p_ct, c_leaf, c_eph_x, c_ct) = run(honest());
    assert(nf == KAT_NF);
    assert(root == KAT_ROOT);
    assert(p_leaf == KAT_PAYMENT_LEAF);
    assert(p_eph_x == grumpkin::fixed_base(PAYMENT_EPH).x);
    assert(tag == fixtures::payee_view().x);
    assert(wrap == KAT_WRAP);
    assert(p_ct[0] == KAT_PAYMENT_CT_0);
    assert(p_ct[6] == KAT_PAYMENT_CT_6);
    assert(c_leaf == KAT_CHANGE_LEAF);
    assert(c_eph_x == grumpkin::fixed_base(CHANGE_EPH).x);
    assert(c_ct[4] == KAT_CHANGE_CT_4);
}

#[test]
fn payee_reads_the_memo_and_compliance_reads_the_payee_nk() {
    let w = honest();
    let (_, _, p_leaf, p_eph_x, _, wrap, p_ct, _, _, _) = run(w);
    let eph_y = grumpkin::fixed_base(PAYMENT_EPH).y;
    let cek = mint::unwrap_cek(wrap, fixtures::PAYEE_VIEW, p_eph_x, -eph_y);
    let pt = sponge::decrypt(cek, p_ct);
    assert(pt[5] == MEMO[0]);
    assert(pt[6] == MEMO[1]);
    assert(pt[3] == w.payment.owner);
    assert(keys::psi(cek) == w.payment.psi);
    assert(w.payment.leaf() == p_leaf);
    let cek_c = grumpkin::ecdh_x(
        fixtures::COMPLIANCE_SECRET,
        EmbeddedCurvePoint { x: p_eph_x, y: eph_y },
    );
    assert(cek_c == cek);
    assert(sponge::decrypt(cek_c, p_ct)[4] == fixtures::payee_nk_x());
    let payee_nk = grumpkin::fixed_base(fixtures::PAYEE_NK);
    let c = fixtures::compliance_pk();
    assert(
        keys::nullifier(fixtures::PAYEE_NK, c, w.payment.psi, 9)
            == keys::nullifier_from_compliance(
                fixtures::COMPLIANCE_SECRET,
                payee_nk.x,
                payee_nk.y,
                w.payment.psi,
                9,
            ),
    );
}

#[test]
fn accepts_zero_value_change() {
    let _ = run(signed(unsigned(100)));
}

#[test(should_fail_with = "payment value must be non-zero")]
fn rejects_zero_value_payment() {
    let _ = run(signed(unsigned(0)));
}

#[test(should_fail_with = "spend signature invalid")]
fn rejects_memo_changed_after_signing() {
    let mut w = honest();
    w.memo[1] = 1;
    let _ = run(w);
}

#[test(should_fail_with = "spend signature invalid")]
fn rejects_payment_redirected_after_signing() {
    let mut w = honest();
    w.payee_view = grumpkin::fixed_base(18);
    let _ = run(w);
}

#[test(should_fail_with = "spend signature invalid")]
fn rejects_bound_params_changed_after_signing() {
    let mut w = honest();
    w.bound += 1;
    let _ = run(w);
}

#[test(should_fail_with = "payment owner is not the payee's")]
fn rejects_payment_owner_not_payee() {
    let mut w = unsigned(40);
    w.payee_nk_x = grumpkin::fixed_base(14).x;
    let _ = run(signed(w));
}

#[test(should_fail_with = "payment parents must be the hidden sentinel")]
fn rejects_payment_parents_revealed() {
    let mut w = unsigned(40);
    w.payment.parents = pack_parents(INDEX, 0);
    let _ = run(signed(w));
}

#[test(should_fail_with = "outputs must use distinct CEKs")]
fn rejects_shared_ephemeral() {
    let mut w = unsigned(40);
    w.change_eph = PAYMENT_EPH;
    w.change = fixtures::output_note(
        60,
        fixtures::spender_owner(),
        pack_parents(INDEX, 0),
        PAYMENT_EPH,
    );
    let _ = run(signed(w));
}

#[test(should_fail_with = "payee view key not on Grumpkin")]
fn rejects_off_curve_view_key() {
    let mut w = unsigned(40);
    w.payee_view.y += 1;
    let _ = run(signed(w));
}

#[test(should_fail_with = "payee authority key not on Grumpkin")]
fn rejects_off_curve_payee_key() {
    let mut w = unsigned(40);
    w.payee_ak.y += 1;
    let _ = run(signed(w));
}

#[test(should_fail_with = "input is not a v2 note")]
fn rejects_v1_input() {
    let mut w = unsigned(40);
    w.old.note_version = 1;
    let _ = run(signed(w));
}

#[test(should_fail_with = "spender does not own this note")]
fn rejects_wrong_nk() {
    let mut w = unsigned(40);
    w.nk = 9;
    let _ = run(signed(w));
}

#[test(should_fail_with = "C_mint is not the key the note committed")]
fn rejects_stale_c_mint() {
    let mut w = unsigned(40);
    w.c_mint = grumpkin::fixed_base(0x0c0ffef);
    let _ = run(signed(w));
}

#[test(should_fail_with = "value not conserved")]
fn rejects_inflation() {
    let mut w = unsigned(40);
    w.change.value = 61;
    let _ = run(signed(w));
}

#[test(should_fail_with = "change must return to the spender")]
fn rejects_change_to_another_owner() {
    let mut w = unsigned(40);
    w.change.owner = w.payment.owner;
    let _ = run(signed(w));
}

#[test(should_fail_with = "change parents not bound to input")]
fn rejects_unbound_change_parents() {
    let mut w = unsigned(40);
    w.change.parents = 0;
    let _ = run(signed(w));
}

#[test(should_fail_with = "payment asset mismatch")]
fn rejects_payment_asset_swap() {
    let mut w = unsigned(40);
    w.payment.asset_id += 1;
    let _ = run(signed(w));
}

#[test(should_fail_with = "change asset mismatch")]
fn rejects_change_asset_swap() {
    let mut w = unsigned(40);
    w.change.asset_id += 1;
    let _ = run(signed(w));
}

#[test(should_fail_with = "spend signature invalid")]
fn rejects_z_plus_one() {
    let mut w = honest();
    w.z += 1;
    let _ = run(w);
}

global KAT_NF: Field = 0x0b2e7b379a4da49516d39bc1249903a589459231e88b0f088075046e903fa27c;
global KAT_ROOT: Field = 0x264c2ab3ec70764c8e4f9722fb31700b7dc9321fa8ca41ec6e5419d7f9e6f87c;
global KAT_PAYMENT_LEAF: Field = 0x086b326b331eb30ff7059f7190454a020d290a95c980804352d9c8ee4c83b282;
global KAT_WRAP: Field = 0x03ccd1bafc8f6821b9cf803795b0409fda4d4a8d64aabbb24cba01aa8011bb6d;
global KAT_PAYMENT_CT_0: Field = 0x0f1762d7b1aae1801f3cd903e1d261b4f2fffd2a15bfc7ac250d75544d9de9bf;
global KAT_PAYMENT_CT_6: Field = 0x01feef1a8fef39a633f8fd33bfb0c51a287bccaa0faf5406b13d7904aa031788;
global KAT_CHANGE_LEAF: Field = 0x14b5ad4c1b6f58cb35780fa544692d3d1eee10d2e7a798580dbf7f7c1180885a;
global KAT_CHANGE_CT_4: Field = 0x1da9113450c1a7be1c3d7145f7a4580058b6b7f7f6bc3f5c33d956dbbd5d05ae;

global BIG_EPH: Field = 0x2000000000000000000000000000000000000000000000000000000000000000;
global Q_MINUS_P: Field = 147946756881789318990833708069417712966;

// q - eph, reduced into Fr, is a different scalar with the same CEK: the distinctness rule must still fire.
#[test(should_fail_with = "outputs must use distinct CEKs")]
fn rejects_negated_ephemeral_sharing_a_cek() {
    let mut w = unsigned(40);
    let twin = Q_MINUS_P - BIG_EPH;
    assert(
        grumpkin::ecdh_x(twin, fixtures::compliance_pk())
            == grumpkin::ecdh_x(BIG_EPH, fixtures::compliance_pk()),
    );
    w.payment_eph = BIG_EPH;
    w.payment = fixtures::output_note(40, w.payment.owner, w.payment.parents, BIG_EPH);
    w.change_eph = twin;
    w.change = fixtures::output_note(60, fixtures::spender_owner(), pack_parents(INDEX, 0), twin);
    let _ = run(signed(w));
}
