use crate::main;
use ::shared::{grumpkin, keys, keystore, message, TREE_DEPTH};
use ::shared::note::{Note, pack_parents};
use ::shared::spend::KeystoreWitness;
use std::embedded_curve_ops::EmbeddedCurvePoint;

global BOUND: Field = 0x0b0b;
global INDEX: Field = 1;
global EPH_1: Field = 0x0e0e;
global EPH_2: Field = 0x0f0f;
global NONCE: Field = 0x0d0d;
global BLIND_1: Field = 0x0c01;
global BLIND_2: Field = 0x0c02;

struct Witness {
    bound: Field,
    cx: Field,
    cy: Field,
    note_in: Note,
    ak: EmbeddedCurvePoint,
    nk: Field,
    owner_tag: Field,
    ks: KeystoreWitness,
    ks_root: Field,
    c_mint: EmbeddedCurvePoint,
    index: Field,
    path: [Field; TREE_DEPTH],
    r: EmbeddedCurvePoint,
    z: Field,
    out_1: Note,
    eph_1: Field,
    blind_1: Field,
    out_2: Note,
    eph_2: Field,
    blind_2: Field,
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
        owner_tag: fixtures::SPENDER_TAG,
        ks: fixtures::key_keystore(),
        ks_root: fixtures::ks_root(),
        c_mint: c,
        index: INDEX,
        path,
        r: c,
        z: 0,
        out_1: fixtures::output_note(30, owner, pack_parents(INDEX, 0), EPH_1),
        eph_1: EPH_1,
        blind_1: 0,
        out_2: fixtures::output_note(70, owner, pack_parents(INDEX, 0), EPH_2),
        eph_2: EPH_2,
        blind_2: 0,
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

// A keystore account's split: both outputs return to the account, each under its own blind.
fn account(w: Witness) -> Witness {
    let mut a = w;
    a.nk = fixtures::account_nk_d();
    a.ks = fixtures::account_keystore();
    a.owner_tag = fixtures::account_tag();
    a.note_in.owner = fixtures::account_owner();
    a.out_1.owner = fixtures::account_owner_with(BLIND_1);
    a.blind_1 = BLIND_1;
    a.out_2.owner = fixtures::account_owner_with(BLIND_2);
    a.blind_2 = BLIND_2;
    a
}

fn run(w: Witness) -> (Field, Field, Field, Field, [Field; 5], Field, Field, [Field; 5]) {
    main(
        w.bound,
        fixtures::TIME_WORD,
        w.ks_root,
        fixtures::HOOK_ROOT,
        w.cx,
        w.cy,
        w.note_in,
        w.ak,
        w.nk,
        w.owner_tag,
        w.ks,
        w.c_mint,
        w.index,
        w.path,
        w.r,
        w.z,
        w.out_1,
        w.eph_1,
        w.blind_1,
        w.out_2,
        w.eph_2,
        w.blind_2,
    )
}

#[test]
fn kat_split() {
    let (nf, root, leaf_1, eph_x_1, ct_1, leaf_2, eph_x_2, ct_2) = run(signed(unsigned()));
    assert(nf == KAT_NF);
    assert(root == KAT_ROOT);
    assert(leaf_1 == KAT_LEAF_1);
    assert(leaf_2 == KAT_LEAF_2);
    assert(eph_x_1 == grumpkin::fixed_base(EPH_1).x);
    assert(eph_x_2 == grumpkin::fixed_base(EPH_2).x);
    assert(ct_1[0] == KAT_CT_1_0);
    assert(ct_2[0] == KAT_CT_2_0);
}

#[test]
fn compliance_opens_both_outputs() {
    let w = signed(unsigned());
    let (_, _, leaf_1, _, ct_1, leaf_2, _, ct_2) = run(w);
    let nk_x = grumpkin::fixed_base(fixtures::SPENDER_NK).x;
    let _ = fixtures::assert_compliance_opens(
        w.out_1,
        nk_x,
        fixtures::eph_pub_other_root(EPH_1),
        leaf_1,
        ct_1,
    );
    let _ = fixtures::assert_compliance_opens(
        w.out_2,
        nk_x,
        fixtures::eph_pub_other_root(EPH_2),
        leaf_2,
        ct_2,
    );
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
    w.out_2.owner = fixtures::payee_owner();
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
    w.out_1.owner = fixtures::payee_owner();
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

#[test(should_fail_with = "input carries a rule this circuit does not enforce")]
fn rejects_a_rule_on_the_input() {
    let mut w = signed(unsigned());
    w.note_in.conditions_hash = fixtures::timelock_rule();
    let _ = run(w);
}

#[test(should_fail_with = "output rule slot must be zero")]
fn rejects_a_rule_on_the_first_output() {
    let mut w = unsigned();
    w.out_1.conditions_hash = fixtures::timelock_rule();
    let _ = run(signed(w));
}

#[test(should_fail_with = "output rule slot must be zero")]
fn rejects_a_rule_on_the_second_output() {
    let mut w = unsigned();
    w.out_2.conditions_hash = fixtures::timelock_rule();
    let _ = run(signed(w));
}

global KAT_NF: Field = 0x275061f24d636145d25ef0756a414096f5da1ec2e72f18859f8d0b1562b6d2b4;
global KAT_ROOT: Field = 0x14cf41c7cd9c034ebee7e77c9e89279c1ac85f61776fa0b12643f24958532e90;
global KAT_LEAF_1: Field = 0x2d5c47b4b2b42d8cda650146700e88d14c470d74f7fe6a415871083362827eae;
global KAT_LEAF_2: Field = 0x2e07390ba28e5bdf45fb41361816c8cdb220ab197820a569403a01d029f2f04b;
global KAT_CT_1_0: Field = 0x1db0b131061e6c4b7b47045d9ef0311c5fa1a8284938546f4b74e02a8a7f383b;
global KAT_CT_2_0: Field = 0x19ce178582ce83491a828650b0fabe47cf7908eda91920f9b8372709b3318cff;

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

#[test]
fn an_account_owner_splits_and_compliance_reads_its_address_point() {
    let w = signed(account(unsigned()));
    let (nf, _, leaf_1, _, ct_1, leaf_2, _, ct_2) = run(w);
    let nk_d = grumpkin::fixed_base(fixtures::account_nk_d());
    assert(
        nf
            == keys::nullifier_from_compliance(
                fixtures::COMPLIANCE_SECRET,
                nk_d.x,
                nk_d.y,
                0x0a11ce,
                INDEX,
            ),
    );
    let _ = fixtures::assert_compliance_opens(
        w.out_1,
        nk_d.x,
        fixtures::eph_pub_other_root(EPH_1),
        leaf_1,
        ct_1,
    );
    let _ = fixtures::assert_compliance_opens(
        w.out_2,
        nk_d.x,
        fixtures::eph_pub_other_root(EPH_2),
        leaf_2,
        ct_2,
    );
}

// Both owner kinds prove against the same public values.
#[test]
fn both_owner_kinds_share_one_statement() {
    let key = signed(unsigned());
    let acct = signed(account(unsigned()));
    assert((key.bound == acct.bound) & (key.ks_root == acct.ks_root));
    assert((key.cx == acct.cx) & (key.cy == acct.cy));
    let _ = run(key);
    let _ = run(acct);
}

#[test(should_fail_with = "key not authorised by the keystore")]
fn an_account_key_outside_its_leaf_cannot_spend() {
    let mut w = account(unsigned());
    w.ks.leaf.spend_commit = keystore::key_commit(fixtures::account_id(), fixtures::payee_ak());
    w.ks_root = keystore::sparse_root(w.ks.leaf.hash(), fixtures::ACCOUNT_SLOT, w.ks.path);
    let _ = run(signed(w));
}

#[test(should_fail_with = "split outputs must return to the spender")]
fn an_account_output_to_another_account_is_refused() {
    let mut w = account(unsigned());
    w.out_2.owner = keys::account_owner(
        keys::handle(fixtures::account_id() + 1, BLIND_2),
        grumpkin::fixed_base(fixtures::account_nk_d()).x,
        fixtures::account_tag(),
    );
    let _ = run(signed(w));
}

// Split outputs keep the owner tag the input was opened with.
#[test(should_fail_with = "split outputs must return to the spender")]
fn an_output_under_another_owner_tag_is_refused() {
    let mut w = unsigned();
    w.out_2.owner = keys::owner(
        fixtures::spender_ak(),
        grumpkin::fixed_base(fixtures::SPENDER_NK).x,
        fixtures::SPENDER_TAG + 1,
    );
    let _ = run(signed(w));
}

#[test(should_fail_with = "split outputs must return to the spender")]
fn an_account_output_under_another_owner_tag_is_refused() {
    let mut w = account(unsigned());
    w.out_2.owner = keys::account_owner(
        keys::handle(fixtures::account_id(), BLIND_2),
        grumpkin::fixed_base(fixtures::account_nk_d()).x,
        fixtures::account_tag() + 1,
    );
    let _ = run(signed(w));
}
