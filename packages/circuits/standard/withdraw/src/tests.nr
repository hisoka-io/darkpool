use crate::main;
use ::shared::{grumpkin, keys, keystore, message, TREE_DEPTH};
use ::shared::note::{Note, pack_parents};
use ::shared::spend::KeystoreWitness;
use std::embedded_curve_ops::EmbeddedCurvePoint;

global BOUND: Field = 0x0b0b;
global INDEX: Field = 1;
global SIBLING: Field = 0x5151;
global CHANGE_EPH: Field = 0x0e0e;
global NONCE: Field = 0x0d0d;
global INPUT_PSI: Field = 0x0a11ce;
global RECIPIENT: Field = 0xc0;
global CHANGE_BLIND: Field = 0x0c0b;

struct Witness {
    bound: Field,
    cx: Field,
    cy: Field,
    value: u128,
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
    change: Note,
    eph: Field,
    blind: Field,
}

fn unsigned(nk: Field) -> Witness {
    let c = fixtures::compliance_pk();
    let owner = keys::owner(
        fixtures::spender_ak(),
        grumpkin::fixed_base(nk).x,
        fixtures::SPENDER_TAG,
    );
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
        owner_tag: fixtures::SPENDER_TAG,
        ks: fixtures::key_keystore(),
        ks_root: fixtures::ks_root(),
        c_mint: c,
        index: INDEX,
        path,
        r: c,
        z: 0,
        change: fixtures::output_note(60, owner, pack_parents(INDEX, 0), CHANGE_EPH),
        eph: CHANGE_EPH,
        blind: 0,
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

// The same withdraw by a keystore account: the input sits at the account's address, the change goes to the account
// under a fresh blind, and the live key in the account's leaf signs.
fn account(w: Witness) -> Witness {
    let mut a = w;
    a.nk = fixtures::account_nk_d();
    a.ks = fixtures::account_keystore();
    a.owner_tag = fixtures::account_tag();
    a.old.owner = fixtures::account_owner();
    a.change.owner = fixtures::account_owner_with(CHANGE_BLIND);
    a.blind = CHANGE_BLIND;
    a
}

fn honest_account() -> Witness {
    signed(account(unsigned(fixtures::SPENDER_NK)))
}

fn run(w: Witness) -> (Field, Field, Field, Field, Field, [Field; 5]) {
    main(
        w.bound,
        fixtures::TIME_WORD,
        w.ks_root,
        fixtures::HOOK_ROOT,
        w.cx,
        w.cy,
        RECIPIENT,
        w.value,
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
        w.change,
        w.eph,
        w.blind,
    )
}

#[test]
fn kat_withdraw() {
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

// The statement carries the time word, keystore root, hook root and recipient for the pool to check and for rule
// circuits to read; a key owner's outputs never depend on them.
#[test]
fn context_words_are_left_to_the_pool() {
    let w = honest();
    let expected = run(w);
    let other = main(
        w.bound,
        fixtures::TIME_WORD + 1,
        w.ks_root + 1,
        1,
        w.cx,
        w.cy,
        RECIPIENT + 1,
        w.value,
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
        w.change,
        w.eph,
        w.blind,
    );
    assert(other == expected);
}

#[test]
fn compliance_decrypts_the_change_and_reads_nk() {
    let w = honest();
    let (_, _, _, change_leaf, eph_x, ct) = run(w);
    assert(eph_x == fixtures::eph_pub_other_root(CHANGE_EPH).x);
    let _ = fixtures::assert_compliance_opens(
        w.change,
        grumpkin::fixed_base(fixtures::SPENDER_NK).x,
        fixtures::eph_pub_other_root(CHANGE_EPH),
        change_leaf,
        ct,
    );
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

#[test(should_fail_with = "input note version unsupported")]
fn rejects_an_unsupported_input_version() {
    let mut w = unsigned(fixtures::SPENDER_NK);
    w.old.note_version = 2;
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
    w.old.owner = keys::owner(w.ak, grumpkin::fixed_base(w.nk).x, w.owner_tag);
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

#[test(should_fail_with = "input carries a rule this circuit does not enforce")]
fn rejects_input_rule() {
    let mut w = unsigned(fixtures::SPENDER_NK);
    w.old.conditions_hash = fixtures::timelock_rule();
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
    w.change.conditions_hash = fixtures::timelock_rule();
    let _ = run(signed(w));
}

global KAT_NF: Field = 0x275061f24d636145d25ef0756a414096f5da1ec2e72f18859f8d0b1562b6d2b4;
global KAT_ROOT: Field = 0x14cf41c7cd9c034ebee7e77c9e89279c1ac85f61776fa0b12643f24958532e90;
global KAT_CHANGE_LEAF: Field = 0x06b89ddfc3a12ebec1c82342970aecc9de93172e8c00400dd0ad879bcd52cee9;
global KAT_CT_0: Field = 0x1656c2c7586c30ac79a42bacfb1b7b316bca6059a42a955054b42da17b14979b;
global KAT_CT_4: Field = 0x2ed6b69879e45cdacad8e910a2c14b65da42ef5f9fbd3061cf950c1b8a622380;

#[test]
fn an_account_owner_spends_and_compliance_reads_its_address_point() {
    let w = honest_account();
    let (nf, _, _, change_leaf, _, ct) = run(w);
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
        change_leaf,
        ct,
    );
}

// Both owner kinds prove against the same public values: one statement shape, nothing that names the kind.
#[test]
fn both_owner_kinds_share_one_statement() {
    let key = honest();
    let acct = honest_account();
    assert(key.bound == acct.bound);
    assert(key.ks_root == acct.ks_root);
    assert(key.value == acct.value);
    assert((key.cx == acct.cx) & (key.cy == acct.cy));
    let (_, _, asset_key, _, _, _) = run(key);
    let (_, _, asset_acct, _, _, _) = run(acct);
    assert(asset_key == asset_acct);
}

#[test(should_fail_with = "key not authorised by the keystore")]
fn an_account_key_outside_its_leaf_cannot_spend() {
    let mut w = account(unsigned(fixtures::SPENDER_NK));
    w.ks.leaf.spend_commit = keystore::key_commit(fixtures::account_id(), fixtures::payee_ak());
    w.ks_root = keystore::sparse_root(w.ks.leaf.hash(), fixtures::ACCOUNT_SLOT, w.ks.path);
    let _ = run(signed(w));
}

#[test(should_fail_with = "keystore leaf not under the keystore root")]
fn an_account_spend_refuses_another_keystore_root() {
    let mut w = honest_account();
    w.ks_root += 1;
    let _ = run(w);
}

#[test(should_fail_with = "change must return to the spender")]
fn account_change_to_another_account_is_refused() {
    let mut w = account(unsigned(fixtures::SPENDER_NK));
    w.change.owner = keys::account_owner(
        keys::handle(fixtures::account_id() + 1, CHANGE_BLIND),
        grumpkin::fixed_base(fixtures::account_nk_d()).x,
        fixtures::account_tag(),
    );
    let _ = run(signed(w));
}

#[test(should_fail_with = "change must return to the spender")]
fn account_change_under_another_nullifier_point_is_refused() {
    let mut w = account(unsigned(fixtures::SPENDER_NK));
    w.change.owner = keys::account_owner(
        keys::handle(fixtures::account_id(), CHANGE_BLIND),
        grumpkin::fixed_base(fixtures::ACCOUNT_NK_D + 1).x,
        fixtures::account_tag(),
    );
    let _ = run(signed(w));
}

#[test(should_fail_with = "change must return to the spender")]
fn key_change_under_an_account_form_is_refused() {
    let mut w = unsigned(fixtures::SPENDER_NK);
    w.change.owner = keys::account_owner(
        keys::handle(0, 0),
        grumpkin::fixed_base(fixtures::SPENDER_NK).x,
        fixtures::SPENDER_TAG,
    );
    let _ = run(signed(w));
}

// Change keeps the owner tag the input was opened with: change under another tag is refused, for both owner kinds.
#[test(should_fail_with = "change must return to the spender")]
fn key_change_under_another_owner_tag_is_refused() {
    let mut w = unsigned(fixtures::SPENDER_NK);
    w.change.owner = keys::owner(
        fixtures::spender_ak(),
        grumpkin::fixed_base(fixtures::SPENDER_NK).x,
        fixtures::SPENDER_TAG + 1,
    );
    let _ = run(signed(w));
}

#[test(should_fail_with = "change must return to the spender")]
fn account_change_under_another_owner_tag_is_refused() {
    let mut w = account(unsigned(fixtures::SPENDER_NK));
    w.change.owner = keys::account_owner(
        keys::handle(fixtures::account_id(), CHANGE_BLIND),
        grumpkin::fixed_base(fixtures::account_nk_d()).x,
        fixtures::account_tag() + 1,
    );
    let _ = run(signed(w));
}

// The input opens only under the tag its owner commits to.
#[test(should_fail_with = "spender does not own this note")]
fn an_input_does_not_open_under_another_owner_tag() {
    let mut w = honest();
    w.owner_tag += 1;
    let _ = run(w);
}
