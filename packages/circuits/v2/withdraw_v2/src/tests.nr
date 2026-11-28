use crate::main;
use ::shared::TREE_DEPTH;
use ::shared_v2::{fixtures, grumpkin, keys, message, sponge};
use ::shared_v2::note::{NoteV2, pack_parents};
use std::embedded_curve_ops::EmbeddedCurvePoint;

global BOUND: Field = 0x0b0b;
global INDEX: Field = 1;
global SIBLING: Field = 0x5151;
global CHANGE_EPH: Field = 0x0e0e;
global NONCE: Field = 0x0d0d;
global INPUT_PSI: Field = 0x0a11ce;

struct Witness {
    bound: Field,
    cx: Field,
    cy: Field,
    value: u128,
    old: NoteV2,
    ak: EmbeddedCurvePoint,
    nk: Field,
    c_mint: EmbeddedCurvePoint,
    index: Field,
    path: [Field; TREE_DEPTH],
    r: EmbeddedCurvePoint,
    z: Field,
    change: NoteV2,
    eph: Field,
}

fn unsigned(nk: Field) -> Witness {
    let c = fixtures::compliance_pk();
    let owner = keys::owner(fixtures::spender_ak(), grumpkin::fixed_base(nk).x);
    let mut path: [Field; TREE_DEPTH] = [0; TREE_DEPTH];
    path[0] = SIBLING;
    Witness {
        bound: BOUND,
        cx: c.x,
        cy: c.y,
        value: 40,
        old: fixtures::note(100, owner, INPUT_PSI, 0, c.x),
        ak: fixtures::spender_ak(),
        nk,
        c_mint: c,
        index: INDEX,
        path,
        r: c,
        z: 0,
        change: fixtures::output_note(60, owner, pack_parents(INDEX, 0), CHANGE_EPH),
        eph: CHANGE_EPH,
    }
}

// Signs what an honest owner would sign for w's outputs.
fn signed(w: Witness) -> Witness {
    let mut s = w;
    let nf = keys::nullifier(w.nk, w.c_mint, w.old.psi, w.index);
    let m = message::withdraw(nf, w.change.leaf(), w.value, w.old.asset_id, w.bound);
    let (r, z) = fixtures::sign_unit(m, NONCE);
    s.r = r;
    s.z = z;
    s
}

fn honest() -> Witness {
    signed(unsigned(fixtures::SPENDER_NK))
}

fn run(w: Witness) -> (Field, Field, Field, Field, Field, [Field; 5]) {
    main(
        w.bound,
        w.cx,
        w.cy,
        w.value,
        w.old,
        w.ak,
        w.nk,
        w.c_mint,
        w.index,
        w.path,
        w.r,
        w.z,
        w.change,
        w.eph,
    )
}

#[test]
fn kat_withdraw_v2() {
    let w = honest();
    let (nf, root, asset, change_leaf, eph_x, ct) = run(w);
    assert(nf == KAT_NF);
    assert(root == KAT_ROOT);
    assert(asset == fixtures::ASSET);
    assert(change_leaf == KAT_CHANGE_LEAF);
    assert(eph_x == grumpkin::fixed_base(CHANGE_EPH).x);
    assert(ct[0] == KAT_CT_0);
    assert(ct[4] == KAT_CT_4);
    let nk_pub = grumpkin::fixed_base(fixtures::SPENDER_NK);
    assert(
        nf
            == keys::nullifier_from_compliance(
                fixtures::COMPLIANCE_SECRET,
                nk_pub.x,
                nk_pub.y,
                INPUT_PSI,
                INDEX,
            ),
    );
}

#[test]
fn compliance_decrypts_the_change_and_reads_nk() {
    let w = honest();
    let (_, _, _, _, eph_x, ct) = run(w);
    let eph_y = grumpkin::fixed_base(CHANGE_EPH).y;
    let cek = grumpkin::ecdh_x(
        fixtures::COMPLIANCE_SECRET,
        EmbeddedCurvePoint { x: eph_x, y: -eph_y },
    );
    let pt = sponge::decrypt(cek, ct);
    let head = w.change.packed_head();
    assert(pt[0] == head[0]);
    assert(pt[1] == head[1]);
    assert(pt[3] == w.change.owner);
    assert(pt[4] == grumpkin::fixed_base(fixtures::SPENDER_NK).x);
    assert(keys::psi(cek) == w.change.psi);
}

#[test]
fn accepts_odd_nk() {
    let _ = run(signed(unsigned(7)));
}

#[test]
fn twin_c_mint_gives_the_same_nullifier() {
    let (nf, _, _, _, _, _) = run(honest());
    let mut w = unsigned(fixtures::SPENDER_NK);
    w.c_mint = EmbeddedCurvePoint { x: w.c_mint.x, y: -w.c_mint.y };
    let (nf_twin, _, _, _, _, _) = run(signed(w));
    assert(nf_twin == nf);
}

#[test(should_fail_with = "spend signature invalid")]
fn rejects_z_plus_one() {
    let mut w = honest();
    w.z += 1;
    let _ = run(w);
}

#[test(should_fail_with = "spend signature invalid")]
fn rejects_bound_params_changed_after_signing() {
    let mut w = honest();
    w.bound += 1;
    let _ = run(w);
}

#[test(should_fail_with = "spend signature invalid")]
fn rejects_value_moved_after_signing() {
    let mut w = honest();
    w.value = 39;
    w.change.value = 61;
    let _ = run(w);
}

#[test(should_fail_with = "input is not a v2 note")]
fn rejects_v1_input() {
    let mut w = unsigned(fixtures::SPENDER_NK);
    w.old.note_version = 1;
    let _ = run(signed(w));
}

#[test(should_fail_with = "spender does not own this note")]
fn rejects_wrong_nk() {
    let mut w = unsigned(fixtures::SPENDER_NK);
    w.nk = 9;
    let _ = run(signed(w));
}

#[test(should_fail_with = "nullifier key must be non-zero")]
fn rejects_zero_nk() {
    let mut w = unsigned(fixtures::SPENDER_NK);
    w.nk = 0;
    let _ = run(w);
}

#[test(should_fail_with = "spend signature invalid")]
fn rejects_another_authority_key() {
    let mut w = honest();
    w.ak = fixtures::payee_ak();
    w.old.owner = keys::owner(w.ak, grumpkin::fixed_base(w.nk).x);
    w.change.owner = w.old.owner;
    let _ = run(w);
}

#[test(should_fail_with = "C_mint is not the key the note committed")]
fn rejects_stale_c_mint() {
    let mut w = unsigned(fixtures::SPENDER_NK);
    w.c_mint = grumpkin::fixed_base(0x0c0ffef);
    let _ = run(signed(w));
}

#[test(should_fail_with = "C_mint not on Grumpkin")]
fn rejects_off_curve_c_mint() {
    let mut w = unsigned(fixtures::SPENDER_NK);
    w.c_mint.y += 1;
    let _ = run(w);
}

#[test(should_fail_with = "input carries a rule no v2 circuit enforces")]
fn rejects_input_rule() {
    let mut w = unsigned(fixtures::SPENDER_NK);
    w.old.conditions_hash = 1;
    let _ = run(signed(w));
}

#[test(should_fail_with = "compliance key not on Grumpkin")]
fn rejects_off_curve_compliance_key() {
    let mut w = honest();
    w.cy += 1;
    let _ = run(w);
}

#[test(should_fail_with = "change must return to the spender")]
fn rejects_change_to_another_owner() {
    let mut w = unsigned(fixtures::SPENDER_NK);
    w.change = fixtures::output_note(
        60,
        fixtures::spender_owner() + 1,
        pack_parents(INDEX, 0),
        CHANGE_EPH,
    );
    let _ = run(signed(w));
}

#[test(should_fail_with = "change parents not bound to input")]
fn rejects_unbound_parents() {
    let mut w = unsigned(fixtures::SPENDER_NK);
    w.change.parents = pack_parents(INDEX + 1, 0);
    let _ = run(signed(w));
}

#[test(should_fail_with = "value not conserved")]
fn rejects_inflation() {
    let mut w = unsigned(fixtures::SPENDER_NK);
    w.change.value = 61;
    let _ = run(signed(w));
}

#[test(should_fail_with = "change asset mismatch")]
fn rejects_asset_swap() {
    let mut w = unsigned(fixtures::SPENDER_NK);
    w.change.asset_id += 1;
    let _ = run(signed(w));
}

#[test(should_fail_with = "output C_mint must be the current compliance key")]
fn rejects_change_under_another_compliance_key() {
    let mut w = unsigned(fixtures::SPENDER_NK);
    w.change.c_mint_x += 1;
    let _ = run(signed(w));
}

#[test(should_fail_with = "psi not bound to CEK")]
fn rejects_change_psi_not_from_eph() {
    let mut w = unsigned(fixtures::SPENDER_NK);
    w.eph += 1;
    let _ = run(signed(w));
}

#[test(should_fail_with = "output rule slot must be zero")]
fn rejects_change_rule() {
    let mut w = unsigned(fixtures::SPENDER_NK);
    w.change.conditions_hash = 1;
    let _ = run(signed(w));
}

global KAT_NF: Field = 0x0b2e7b379a4da49516d39bc1249903a589459231e88b0f088075046e903fa27c;
global KAT_ROOT: Field = 0x264c2ab3ec70764c8e4f9722fb31700b7dc9321fa8ca41ec6e5419d7f9e6f87c;
global KAT_CHANGE_LEAF: Field = 0x14b5ad4c1b6f58cb35780fa544692d3d1eee10d2e7a798580dbf7f7c1180885a;
global KAT_CT_0: Field = 0x1058a0ffef07c0cce4abd4460b2a03993d695fb5e45d071fe484e7d5564e5be9;
global KAT_CT_4: Field = 0x1da9113450c1a7be1c3d7145f7a4580058b6b7f7f6bc3f5c33d956dbbd5d05ae;
