use crate::main;
use ::shared::TREE_DEPTH;
use ::shared_v2::{fixtures, grumpkin, keys, message};
use ::shared_v2::note::{NoteV2, pack_parents};
use std::embedded_curve_ops::EmbeddedCurvePoint;

global BOUND: Field = 0x0b0b;
global INDEX: Field = 1;
global EPH_1: Field = 0x0e0e;
global EPH_2: Field = 0x0f0f;
global NONCE: Field = 0x0d0d;

struct Witness {
    bound: Field,
    cx: Field,
    cy: Field,
    note_in: NoteV2,
    ak: EmbeddedCurvePoint,
    nk: Field,
    c_mint: EmbeddedCurvePoint,
    index: Field,
    path: [Field; TREE_DEPTH],
    r: EmbeddedCurvePoint,
    z: Field,
    out_1: NoteV2,
    eph_1: Field,
    out_2: NoteV2,
    eph_2: Field,
}

fn unsigned() -> Witness {
    let c = fixtures::compliance_pk();
    let owner = fixtures::spender_owner();
    let mut path: [Field; TREE_DEPTH] = [0; TREE_DEPTH];
    path[0] = 0x5151;
    Witness {
        bound: BOUND,
        cx: c.x,
        cy: c.y,
        note_in: fixtures::note(100, owner, 0x0a11ce, 0, c.x),
        ak: fixtures::spender_ak(),
        nk: fixtures::SPENDER_NK,
        c_mint: c,
        index: INDEX,
        path,
        r: c,
        z: 0,
        out_1: fixtures::output_note(30, owner, pack_parents(INDEX, 0), EPH_1),
        eph_1: EPH_1,
        out_2: fixtures::output_note(70, owner, pack_parents(INDEX, 0), EPH_2),
        eph_2: EPH_2,
    }
}

fn signed(w: Witness) -> Witness {
    let mut s = w;
    let nf = keys::nullifier(w.nk, w.c_mint, w.note_in.psi, w.index);
    let (r, z) = fixtures::sign_unit(
        message::split(nf, w.out_1.leaf(), w.out_2.leaf(), w.bound),
        NONCE,
    );
    s.r = r;
    s.z = z;
    s
}

fn run(w: Witness) -> (Field, Field, Field, Field, [Field; 5], Field, Field, [Field; 5]) {
    main(
        w.bound,
        w.cx,
        w.cy,
        w.note_in,
        w.ak,
        w.nk,
        w.c_mint,
        w.index,
        w.path,
        w.r,
        w.z,
        w.out_1,
        w.eph_1,
        w.out_2,
        w.eph_2,
    )
}

#[test]
fn kat_split_v2() {
    let (nf, root, leaf_1, eph_x_1, _, leaf_2, eph_x_2, _) = run(signed(unsigned()));
    assert(nf == KAT_NF);
    assert(root == KAT_ROOT);
    assert(leaf_1 == KAT_LEAF_1);
    assert(leaf_2 == KAT_LEAF_2);
    assert(eph_x_1 == grumpkin::fixed_base(EPH_1).x);
    assert(eph_x_2 == grumpkin::fixed_base(EPH_2).x);
}

#[test(should_fail_with = "spend signature invalid")]
fn rejects_outputs_swapped_after_signing() {
    let mut w = signed(unsigned());
    let o = w.out_1;
    w.out_1 = w.out_2;
    w.out_2 = o;
    let e = w.eph_1;
    w.eph_1 = w.eph_2;
    w.eph_2 = e;
    let _ = run(w);
}

#[test(should_fail_with = "split outputs must return to the spender")]
fn rejects_second_output_to_another_owner() {
    let mut w = unsigned();
    w.out_2.owner = keys::owner(fixtures::payee_ak(), fixtures::payee_nk_x());
    let _ = run(signed(w));
}

#[test(should_fail_with = "out2 parents not bound to input")]
fn rejects_unbound_second_parents() {
    let mut w = unsigned();
    w.out_2.parents = 0;
    let _ = run(signed(w));
}

#[test(should_fail_with = "out1 asset mismatch")]
fn rejects_first_output_asset_swap() {
    let mut w = unsigned();
    w.out_1.asset_id += 1;
    let _ = run(signed(w));
}

#[test(should_fail_with = "split outputs must return to the spender")]
fn rejects_first_output_to_another_owner() {
    let mut w = unsigned();
    w.out_1.owner = keys::owner(fixtures::payee_ak(), fixtures::payee_nk_x());
    let _ = run(signed(w));
}

#[test(should_fail_with = "out1 parents not bound to input")]
fn rejects_unbound_first_parents() {
    let mut w = unsigned();
    w.out_1.parents = 0;
    let _ = run(signed(w));
}

#[test(should_fail_with = "compliance key not on Grumpkin")]
fn rejects_off_curve_compliance_key() {
    let mut w = unsigned();
    w.cy += 1;
    let _ = run(signed(w));
}

#[test(should_fail_with = "outputs must use distinct CEKs")]
fn rejects_shared_ephemeral() {
    let mut w = unsigned();
    w.eph_2 = EPH_1;
    w.out_2 = fixtures::output_note(70, fixtures::spender_owner(), pack_parents(INDEX, 0), EPH_1);
    let _ = run(signed(w));
}

#[test(should_fail_with = "value not conserved")]
fn rejects_inflation() {
    let mut w = unsigned();
    w.out_2.value = 71;
    let _ = run(signed(w));
}

#[test(should_fail_with = "out2 asset mismatch")]
fn rejects_asset_swap() {
    let mut w = unsigned();
    w.out_2.asset_id += 1;
    let _ = run(signed(w));
}

#[test(should_fail_with = "spender does not own this note")]
fn rejects_wrong_nk() {
    let mut w = unsigned();
    w.nk = 9;
    let _ = run(signed(w));
}

global KAT_NF: Field = 0x0b2e7b379a4da49516d39bc1249903a589459231e88b0f088075046e903fa27c;
global KAT_ROOT: Field = 0x264c2ab3ec70764c8e4f9722fb31700b7dc9321fa8ca41ec6e5419d7f9e6f87c;
global KAT_LEAF_1: Field = 0x2db3a9f27e9a344cc4da19c5ad55c17ca7e59f56ba797a08d16da4bc806d86a7;
global KAT_LEAF_2: Field = 0x0dc2829e27c0da3009814200764592c17fe307ba81fe762529857e64e9508a99;

global BIG_EPH: Field = 0x2000000000000000000000000000000000000000000000000000000000000000;
global Q_MINUS_P: Field = 147946756881789318990833708069417712966;

// q - eph, reduced into Fr, is a different scalar with the same CEK: the distinctness rule must still fire.
#[test(should_fail_with = "outputs must use distinct CEKs")]
fn rejects_negated_ephemeral_sharing_a_cek() {
    let mut w = unsigned();
    let twin = Q_MINUS_P - BIG_EPH;
    assert(
        grumpkin::ecdh_x(twin, fixtures::compliance_pk())
            == grumpkin::ecdh_x(BIG_EPH, fixtures::compliance_pk()),
    );
    w.eph_1 = BIG_EPH;
    w.out_1 = fixtures::output_note(
        30,
        fixtures::spender_owner(),
        pack_parents(INDEX, 0),
        BIG_EPH,
    );
    w.eph_2 = twin;
    w.out_2 = fixtures::output_note(70, fixtures::spender_owner(), pack_parents(INDEX, 0), twin);
    let _ = run(signed(w));
}
