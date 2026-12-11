use crate::main;
use ::shared::{grumpkin, keys, keystore, message, mint, sponge, tags, TREE_DEPTH};
use ::shared::note::{Note, pack_parents, PARENTS_HIDDEN};
use ::shared::spend::KeystoreWitness;
use std::embedded_curve_ops::EmbeddedCurvePoint;

global BOUND: Field = 0x0b0b;
global INDEX: Field = 1;
global SIBLING: Field = 0x5151;
global PAYMENT_EPH: Field = 0x0f0f;
global CHANGE_EPH: Field = 0x0e0e;
global NONCE: Field = 0x0d0d;
global INPUT_PSI: Field = 0x0a11ce;
global CHANGE_BLIND: Field = 0x0c0b;
// The handle an account address hands a payer: the payer never sees the account id behind it.
global PAYEE_HANDLE: Field = 0x4a4d;
// The account address's owner tag W, read by the payer from the address like its handle.
global PAYEE_ACCOUNT_TAG: Field = 0x5e0006;
// "hi" as a type-1 (UTF-8 text) memo: byte 0 is the memo type.
global MEMO: [Field; 2] = [0x1686900000000000000000000000000000000000000000000000000000000, 0];

struct Witness {
    bound: Field,
    cx: Field,
    cy: Field,
    old: Note,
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
    payee_is_account: bool,
    payee_ak: EmbeddedCurvePoint,
    payee_handle: Field,
    payee_nk_x: Field,
    payee_owner_tag: Field,
    payee_view: EmbeddedCurvePoint,
    payment: Note,
    payment_eph: Field,
    memo: [Field; 2],
    change: Note,
    change_eph: Field,
    change_blind: Field,
}

fn unsigned(payment_value: u128) -> Witness {
    let c = fixtures::compliance_pk();
    let owner = fixtures::spender_owner();
    let payee_owner = fixtures::payee_owner();
    let mut path: [Field; TREE_DEPTH] = [0; TREE_DEPTH];
    path[0] = SIBLING;
    Witness {
        bound: BOUND,
        cx: c.x,
        cy: c.y,
        old: fixtures::note(100, owner, INPUT_PSI, 0, c.x),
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
        payee_is_account: false,
        payee_ak: fixtures::payee_ak(),
        payee_handle: 0,
        payee_nk_x: fixtures::payee_nk_x(),
        payee_owner_tag: fixtures::PAYEE_TAG,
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
        change_blind: 0,
    }
}

// The same payment sent by a keystore account: change returns to the account under a fresh blind.
fn from_account(w: Witness) -> Witness {
    let mut a = w;
    a.nk = fixtures::account_nk_d();
    a.ks = fixtures::account_keystore();
    a.owner_tag = fixtures::account_tag();
    a.old.owner = fixtures::account_owner();
    a.change.owner = fixtures::account_owner_with(CHANGE_BLIND);
    a.change_blind = CHANGE_BLIND;
    a
}

// A payment to an account address: the owner is H_OWNER_ACCOUNT([handle, NK.x, W]) and no AK is involved.
fn to_account(w: Witness) -> Witness {
    let mut a = w;
    a.payee_is_account = true;
    a.payee_handle = PAYEE_HANDLE;
    a.payee_ak = EmbeddedCurvePoint { x: 0, y: 0 };
    a.payee_owner_tag = PAYEE_ACCOUNT_TAG;
    a.payment.owner = keys::account_owner(PAYEE_HANDLE, w.payee_nk_x, PAYEE_ACCOUNT_TAG);
    a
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
        fixtures::TIME_WORD,
        w.ks_root,
        fixtures::HOOK_ROOT,
        w.cx,
        w.cy,
        w.old,
        w.ak,
        w.nk,
        w.owner_tag,
        w.ks,
        w.c_mint,
        w.index,
        w.path,
        w.r,
        w.z,
        w.payee_is_account,
        w.payee_ak,
        w.payee_handle,
        w.payee_nk_x,
        w.payee_owner_tag,
        w.payee_view,
        w.payment,
        w.payment_eph,
        w.memo,
        w.change,
        w.change_eph,
        w.change_blind,
    )
}

#[test]
fn kat_transfer() {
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
fn payee_reads_the_payment_and_compliance_opens_both_outputs() {
    let w = honest();
    let (_, _, p_leaf, p_eph_x, _, wrap, p_ct, c_leaf, _, c_ct) = run(w);
    let eph_y = grumpkin::fixed_base(PAYMENT_EPH).y;
    let cek = mint::unwrap_cek(wrap, fixtures::PAYEE_VIEW, p_eph_x, -eph_y);
    let pt = sponge::decrypt(tags::ENC, cek, p_leaf, p_ct);
    assert(pt[5] == MEMO[0]);
    assert(pt[6] == MEMO[1]);
    assert(pt[3] == w.payment.owner);
    assert(keys::psi(cek) == w.payment.psi);
    assert(w.payment.leaf() == p_leaf);
    let by_compliance = fixtures::assert_compliance_opens(
        w.payment,
        fixtures::payee_nk_x(),
        EmbeddedCurvePoint { x: p_eph_x, y: eph_y },
        p_leaf,
        p_ct,
    );
    assert(by_compliance == pt);
    let _ = fixtures::assert_compliance_opens(
        w.change,
        grumpkin::fixed_base(fixtures::SPENDER_NK).x,
        fixtures::eph_pub_other_root(CHANGE_EPH),
        c_leaf,
        c_ct,
    );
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

#[test(should_fail_with = "address authority key not on Grumpkin")]
fn rejects_off_curve_payee_key() {
    let mut w = unsigned(40);
    w.payee_ak.y += 1;
    let _ = run(signed(w));
}

#[test(should_fail_with = "input note version unsupported")]
fn rejects_an_unsupported_input_version() {
    let mut w = unsigned(40);
    w.old.note_version = 2;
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

#[test(should_fail_with = "input carries a rule this circuit does not enforce")]
fn rejects_a_rule_on_the_input() {
    let mut w = honest();
    w.old.conditions_hash = fixtures::timelock_rule();
    let _ = run(w);
}

#[test(should_fail_with = "output rule slot must be zero")]
fn rejects_a_rule_on_the_payment() {
    let mut w = honest();
    w.payment.conditions_hash = fixtures::timelock_rule();
    let _ = run(signed(w));
}

#[test(should_fail_with = "output rule slot must be zero")]
fn rejects_a_rule_on_the_change() {
    let mut w = honest();
    w.change.conditions_hash = fixtures::timelock_rule();
    let _ = run(signed(w));
}

global KAT_NF: Field = 0x275061f24d636145d25ef0756a414096f5da1ec2e72f18859f8d0b1562b6d2b4;
global KAT_ROOT: Field = 0x14cf41c7cd9c034ebee7e77c9e89279c1ac85f61776fa0b12643f24958532e90;
global KAT_PAYMENT_LEAF: Field = 0x222a28a4b053771ebbfc8109a03d8dc8b519a78e8b3d5696e848b24b082c2d42;
global KAT_WRAP: Field = 0x06968438cfa3b83f544af27f20bd8b27fe1d68e3b2a5a0c197cd4af19117b576;
global KAT_PAYMENT_CT_0: Field = 0x1fc53e3357e2cb91d07e045606e180b1f4953199fce850bc68173bd533de1d04;
global KAT_PAYMENT_CT_6: Field = 0x05449c3777243b43b23d1883c142af46ac634adc984843c2fc79e7cb18815747;
global KAT_CHANGE_LEAF: Field = 0x06b89ddfc3a12ebec1c82342970aecc9de93172e8c00400dd0ad879bcd52cee9;
global KAT_CHANGE_CT_4: Field = 0x2ed6b69879e45cdacad8e910a2c14b65da42ef5f9fbd3061cf950c1b8a622380;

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

#[test]
fn an_account_owner_pays_and_compliance_reads_its_address_point() {
    let w = signed(from_account(unsigned(40)));
    let (nf, _, _, _, _, _, _, c_leaf, _, c_ct) = run(w);
    let nk_d = grumpkin::fixed_base(fixtures::account_nk_d());
    assert(
        nf
            == keys::nullifier_from_compliance(
                fixtures::COMPLIANCE_SECRET,
                nk_d.x,
                nk_d.y,
                INPUT_PSI,
                INDEX,
            ),
    );
    let _ = fixtures::assert_compliance_opens(
        w.change,
        nk_d.x,
        fixtures::eph_pub_other_root(CHANGE_EPH),
        c_leaf,
        c_ct,
    );
}

// Both owner kinds, as sender and as payee, prove against the same public values.
#[test]
fn both_owner_kinds_share_one_statement() {
    let key = honest();
    let acct = signed(to_account(from_account(unsigned(40))));
    assert((key.bound == acct.bound) & (key.ks_root == acct.ks_root));
    assert((key.cx == acct.cx) & (key.cy == acct.cy));
    let (_, _, _, _, tag_key, _, _, _, _, _) = run(key);
    let (_, _, _, _, tag_acct, _, _, _, _, _) = run(acct);
    assert(tag_key == tag_acct);
}

#[test]
fn a_payment_to_an_account_address_opens_to_its_handle() {
    let w = signed(to_account(unsigned(40)));
    let (_, _, p_leaf, p_eph_x, _, _, p_ct, _, _, _) = run(w);
    let eph_y = grumpkin::fixed_base(PAYMENT_EPH).y;
    let pt = fixtures::assert_compliance_opens(
        w.payment,
        fixtures::payee_nk_x(),
        EmbeddedCurvePoint { x: p_eph_x, y: eph_y },
        p_leaf,
        p_ct,
    );
    assert(pt[3] == keys::account_owner(PAYEE_HANDLE, fixtures::payee_nk_x(), PAYEE_ACCOUNT_TAG));
}

#[test(should_fail_with = "payment owner is not the payee's")]
fn a_payment_to_an_account_address_refuses_a_key_owner() {
    let mut w = to_account(unsigned(40));
    w.payment.owner = keys::owner(
        fixtures::payee_ak(),
        fixtures::payee_nk_x(),
        PAYEE_ACCOUNT_TAG,
    );
    let _ = run(signed(w));
}

#[test(should_fail_with = "payment owner is not the payee's")]
fn a_payment_to_a_key_address_refuses_an_account_owner() {
    let mut w = unsigned(40);
    w.payee_handle = PAYEE_HANDLE;
    w.payment.owner =
        keys::account_owner(PAYEE_HANDLE, fixtures::payee_nk_x(), fixtures::PAYEE_TAG);
    let _ = run(signed(w));
}

#[test(should_fail_with = "key not authorised by the keystore")]
fn an_account_key_outside_its_leaf_cannot_spend() {
    let mut w = from_account(unsigned(40));
    w.ks.leaf.spend_commit = keystore::key_commit(fixtures::account_id(), fixtures::payee_ak());
    w.ks_root = keystore::sparse_root(w.ks.leaf.hash(), fixtures::ACCOUNT_SLOT, w.ks.path);
    let _ = run(signed(w));
}

#[test(should_fail_with = "change must return to the spender")]
fn account_change_to_another_account_is_refused() {
    let mut w = from_account(unsigned(40));
    w.change.owner = keys::account_owner(
        keys::handle(fixtures::account_id() + 1, CHANGE_BLIND),
        grumpkin::fixed_base(fixtures::account_nk_d()).x,
        fixtures::account_tag(),
    );
    let _ = run(signed(w));
}

// The payer computes the payee's owner from the address, tag included: a payment under a tag the address does not
// carry is refused, so a payer cannot plant its own tag in a payee's note.
#[test(should_fail_with = "payment owner is not the payee's")]
fn a_payment_refuses_a_tag_the_payee_address_does_not_carry() {
    let mut w = unsigned(40);
    w.payment.owner = keys::owner(
        fixtures::payee_ak(),
        fixtures::payee_nk_x(),
        fixtures::SPENDER_TAG,
    );
    let _ = run(signed(w));
}

#[test(should_fail_with = "payment owner is not the payee's")]
fn a_payment_to_an_account_address_refuses_another_tag() {
    let mut w = to_account(unsigned(40));
    w.payment.owner =
        keys::account_owner(PAYEE_HANDLE, fixtures::payee_nk_x(), PAYEE_ACCOUNT_TAG + 1);
    let _ = run(signed(w));
}

#[test(should_fail_with = "owner tag must be non-zero")]
fn a_payment_refuses_a_zero_payee_tag() {
    let mut w = unsigned(40);
    w.payee_owner_tag = 0;
    w.payment.owner = keys::owner(fixtures::payee_ak(), fixtures::payee_nk_x(), 0);
    let _ = run(signed(w));
}

#[test(should_fail_with = "change must return to the spender")]
fn change_under_another_owner_tag_is_refused() {
    let mut w = unsigned(40);
    w.change.owner = keys::owner(
        fixtures::spender_ak(),
        grumpkin::fixed_base(fixtures::SPENDER_NK).x,
        fixtures::SPENDER_TAG + 1,
    );
    let _ = run(signed(w));
}
