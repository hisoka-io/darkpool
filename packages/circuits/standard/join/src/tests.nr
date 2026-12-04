use crate::main;
use ::shared::{grumpkin, keys, message, sponge, TREE_DEPTH};
use ::shared::note::{Note, pack_parents};
use std::embedded_curve_ops::EmbeddedCurvePoint;

global BOUND: Field = 0x0b0b;
global LEAF_0: Field = 0x5151;
global OUT_EPH: Field = 0x0e0e;
global NONCE: Field = 0x0d0d;
global ROTATED_COMPLIANCE_SECRET: Field = 0x0c0ffef;

struct Witness {
    bound: Field,
    cx: Field,
    cy: Field,
    ak: EmbeddedCurvePoint,
    nk: Field,
    a: Note,
    c_mint_a: EmbeddedCurvePoint,
    index_a: Field,
    path_a: [Field; TREE_DEPTH],
    b: Note,
    c_mint_b: EmbeddedCurvePoint,
    index_b: Field,
    path_b: [Field; TREE_DEPTH],
    r: EmbeddedCurvePoint,
    z: Field,
    out: Note,
    eph: Field,
}

// Tree [LEAF_0, a, b]: a at index 1 under the rotated (older) compliance key, b at index 2 under the current one.
fn unsigned() -> Witness {
    let c = fixtures::compliance_pk();
    let c_old = grumpkin::fixed_base(ROTATED_COMPLIANCE_SECRET);
    let owner = fixtures::spender_owner();
    let a = fixtures::note(30, owner, 0x0a11ce, 0, c_old.x);
    let b = fixtures::note(70, owner, 0x0b0b1e, 0, c.x);
    let mut path_a: [Field; TREE_DEPTH] = [0; TREE_DEPTH];
    path_a[0] = LEAF_0;
    path_a[1] = b.leaf();
    let mut path_b: [Field; TREE_DEPTH] = [0; TREE_DEPTH];
    path_b[1] = sponge::hash(0, [LEAF_0, a.leaf(), 0]);
    Witness {
        bound: BOUND,
        cx: c.x,
        cy: c.y,
        ak: fixtures::spender_ak(),
        nk: fixtures::SPENDER_NK,
        a,
        c_mint_a: c_old,
        index_a: 1,
        path_a,
        b,
        c_mint_b: c,
        index_b: 2,
        path_b,
        r: c,
        z: 0,
        out: fixtures::output_note(100, owner, pack_parents(1, 2), OUT_EPH),
        eph: OUT_EPH,
    }
}

fn signed(w: Witness) -> Witness {
    let mut s = w;
    let nf_a = keys::nullifier(w.nk, w.c_mint_a, w.a.psi, w.index_a);
    let nf_b = keys::nullifier(w.nk, w.c_mint_b, w.b.psi, w.index_b);
    let (r, z) = fixtures::sign_unit(message::join(nf_a, nf_b, w.out.leaf(), w.bound), NONCE);
    s.r = r;
    s.z = z;
    s
}

fn run(w: Witness) -> (Field, Field, Field, Field, Field, [Field; 5]) {
    main(
        w.bound,
        fixtures::TIME_WORD,
        fixtures::HOOK_ROOT,
        w.cx,
        w.cy,
        w.ak,
        w.nk,
        w.a,
        w.c_mint_a,
        w.index_a,
        w.path_a,
        w.b,
        w.c_mint_b,
        w.index_b,
        w.path_b,
        w.r,
        w.z,
        w.out,
        w.eph,
    )
}

#[test]
fn kat_join_across_a_key_rotation() {
    let w = signed(unsigned());
    let (nf_a, nf_b, root, out_leaf, eph_x, ct) = run(w);
    assert(nf_a == KAT_NF_A);
    assert(nf_b == KAT_NF_B);
    assert(root == KAT_ROOT);
    assert(out_leaf == KAT_OUT_LEAF);
    assert(eph_x == grumpkin::fixed_base(OUT_EPH).x);
    assert(grumpkin::ecdh_x(OUT_EPH, fixtures::compliance_pk()) == KAT_CEK);
    assert(ct[4] == KAT_OUT_CT_4);
    let _ = fixtures::assert_compliance_opens(
        w.out,
        grumpkin::fixed_base(fixtures::SPENDER_NK).x,
        fixtures::eph_pub_other_root(OUT_EPH),
        out_leaf,
        ct,
    );
}

#[test(should_fail_with = "spend signature invalid")]
fn rejects_z_plus_one() {
    let mut w = signed(unsigned());
    w.z += 1;
    let _ = run(w);
}

#[test(should_fail_with = "spend signature invalid")]
fn rejects_output_changed_after_signing() {
    let mut w = signed(unsigned());
    w.bound += 1;
    let _ = run(w);
}

#[test(should_fail_with = "spender does not own this note")]
fn rejects_second_input_of_another_owner() {
    let mut w = unsigned();
    w.b.owner = keys::owner(fixtures::payee_ak(), fixtures::payee_nk_x());
    w.path_a[1] = w.b.leaf();
    let _ = run(signed(w));
}

#[test(should_fail_with = "join inputs must be strictly index-ordered")]
fn rejects_reversed_inputs() {
    let w = unsigned();
    let mut s = w;
    s.a = w.b;
    s.c_mint_a = w.c_mint_b;
    s.index_a = w.index_b;
    s.path_a = w.path_b;
    s.b = w.a;
    s.c_mint_b = w.c_mint_a;
    s.index_b = w.index_a;
    s.path_b = w.path_a;
    s.out.parents = pack_parents(2, 1);
    let _ = run(signed(s));
}

#[test(should_fail_with = "inputs must share a root")]
fn rejects_split_roots() {
    let mut w = unsigned();
    w.path_b[2] = 0x77;
    let _ = run(signed(w));
}

#[test(should_fail_with = "C_mint is not the key the note committed")]
fn rejects_current_key_for_a_rotated_note() {
    let mut w = unsigned();
    w.c_mint_a = w.c_mint_b;
    let _ = run(signed(w));
}

#[test(should_fail_with = "input asset mismatch")]
fn rejects_mixed_assets() {
    let mut w = unsigned();
    w.b.asset_id += 1;
    w.path_a[1] = w.b.leaf();
    let _ = run(signed(w));
}

#[test(should_fail_with = "join output must return to the spender")]
fn rejects_output_to_another_owner() {
    let mut w = unsigned();
    w.out.owner = keys::owner(fixtures::payee_ak(), fixtures::payee_nk_x());
    let _ = run(signed(w));
}

#[test(should_fail_with = "output parents not bound to inputs")]
fn rejects_unbound_parents() {
    let mut w = unsigned();
    w.out.parents = pack_parents(1, 3);
    let _ = run(signed(w));
}

#[test(should_fail_with = "value not conserved")]
fn rejects_inflation() {
    let mut w = unsigned();
    w.out.value = 101;
    let _ = run(signed(w));
}

#[test(should_fail_with = "output asset mismatch")]
fn rejects_output_asset_swap() {
    let mut w = unsigned();
    w.out.asset_id += 1;
    let _ = run(signed(w));
}

#[test(should_fail_with = "input note version unsupported")]
fn rejects_an_unsupported_second_input_version() {
    let mut w = unsigned();
    w.b.note_version = 2;
    let _ = run(signed(w));
}

#[test(should_fail_with = "input carries a rule this circuit does not enforce")]
fn rejects_a_rule_on_the_first_input() {
    let mut w = signed(unsigned());
    w.a.conditions_hash = fixtures::timelock_rule();
    let _ = run(w);
}

#[test(should_fail_with = "input carries a rule this circuit does not enforce")]
fn rejects_a_rule_on_the_second_input() {
    let mut w = signed(unsigned());
    w.b.conditions_hash = fixtures::timelock_rule();
    let _ = run(w);
}

#[test(should_fail_with = "output rule slot must be zero")]
fn rejects_a_rule_on_the_output() {
    let mut w = unsigned();
    w.out.conditions_hash = fixtures::timelock_rule();
    let _ = run(signed(w));
}

global KAT_NF_A: Field = 0x0b28012017b0de9ad700c4b92752ea7c92f3b010fae56aa61b6d3deccd21e7ad;
global KAT_NF_B: Field = 0x0090adae1941ac0605a397aad74e032f8a6f81ddcf72890b4bbd07fa706ba2a4;
global KAT_ROOT: Field = 0x3053ced297e9574210c1a04254ec6bab8162945f1753712af86f9b6d5fde0280;
global KAT_OUT_LEAF: Field = 0x2fdd5b69e09afa3cb4357a7c4d424235f6c75c8e50756c37600a58b84abd94b5;
global KAT_CEK: Field = 0x0e4a6160bbcdd5e1dca7158a7c928f11dc8914765bedd73deb0f0f6d2ceceaf2;
global KAT_OUT_CT_4: Field = 0x0c4aedb3acdc8a4e2a89128a7d3bdde7483cee6d4c796e5183ec320aff4ae197;
