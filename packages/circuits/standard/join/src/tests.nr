use crate::main;
use ::shared::{grumpkin, keys, keystore, message, sponge, TREE_DEPTH};
use ::shared::note::{Note, pack_parents};
use ::shared::spend::KeystoreWitness;
use std::embedded_curve_ops::EmbeddedCurvePoint;

global BOUND: Field = 0x0b0b;
global LEAF_0: Field = 0x5151;
global OUT_EPH: Field = 0x0e0e;
global NONCE: Field = 0x0d0d;
global ROTATED_COMPLIANCE_SECRET: Field = 0x0c0ffef;
global BLIND_B: Field = 0x0c0b;
global BLIND_OUT: Field = 0x0c0c;

struct Witness {
    bound: Field,
    cx: Field,
    cy: Field,
    ak: EmbeddedCurvePoint,
    nk: Field,
    owner_tag: Field,
    ks: KeystoreWitness,
    ks_root: Field,
    c_mint: EmbeddedCurvePoint,
    a: Note,
    index_a: Field,
    path_a: [Field; TREE_DEPTH],
    b: Note,
    blind_b: Field,
    index_b: Field,
    path_b: [Field; TREE_DEPTH],
    r: EmbeddedCurvePoint,
    z: Field,
    out: Note,
    eph: Field,
    blind_out: Field,
}

// Tree [LEAF_0, a, b]: a at index 1 and b at index 2, both minted under the current compliance key.
fn unsigned() -> Witness {
    let c = fixtures::compliance_pk();
    let owner = fixtures::spender_owner();
    let a = fixtures::note(30, owner, 0x0a11ce, 0, c.x);
    let b = fixtures::note(70, owner, 0x0b0b1e, 0, c.x);
    with_paths(
        Witness {
            bound: BOUND,
            cx: c.x,
            cy: c.y,
            ak: fixtures::spender_ak(),
            nk: fixtures::SPENDER_NK,
            owner_tag: fixtures::SPENDER_TAG,
            ks: fixtures::key_keystore(),
            ks_root: fixtures::ks_root(),
            c_mint: c,
            a,
            index_a: 1,
            path_a: [0; TREE_DEPTH],
            b,
            blind_b: 0,
            index_b: 2,
            path_b: [0; TREE_DEPTH],
            r: c,
            z: 0,
            out: fixtures::output_note(100, owner, pack_parents(1, 2), OUT_EPH),
            eph: OUT_EPH,
            blind_out: 0,
        },
    )
}

// The paths of tree [LEAF_0, a, b] for the witness's current inputs.
fn with_paths(w: Witness) -> Witness {
    let mut v = w;
    v.path_a = [0; TREE_DEPTH];
    v.path_a[0] = LEAF_0;
    v.path_a[1] = w.b.leaf();
    v.path_b = [0; TREE_DEPTH];
    v.path_b[1] = sponge::hash(0, [LEAF_0, w.a.leaf(), 0]);
    v
}

// Both inputs minted under the rotated (older) compliance key.
fn rotated(w: Witness) -> Witness {
    let mut v = w;
    let c_old = grumpkin::fixed_base(ROTATED_COMPLIANCE_SECRET);
    v.a.c_mint_x = c_old.x;
    v.b.c_mint_x = c_old.x;
    v.c_mint = c_old;
    with_paths(v)
}

// A keystore account's join: the inputs sit at the account's address under two blinds (a payment and an earlier
// change), the output returns to the account under a third.
fn account(w: Witness) -> Witness {
    let mut a = w;
    a.nk = fixtures::account_nk_d();
    a.ks = fixtures::account_keystore();
    a.owner_tag = fixtures::account_tag();
    a.a.owner = fixtures::account_owner();
    a.b.owner = fixtures::account_owner_with(BLIND_B);
    a.blind_b = BLIND_B;
    a.out.owner = fixtures::account_owner_with(BLIND_OUT);
    a.blind_out = BLIND_OUT;
    with_paths(a)
}

fn signed(w: Witness) -> Witness {
    let mut s = w;
    let nf_a = keys::nullifier(w.nk, w.c_mint, w.a.psi, w.index_a);
    let nf_b = keys::nullifier(w.nk, w.c_mint, w.b.psi, w.index_b);
    let (r, z) = fixtures::sign_unit(message::join(nf_a, nf_b, w.out.leaf(), w.bound), NONCE);
    s.r = r;
    s.z = z;
    s
}

fn run(w: Witness) -> (Field, Field, Field, Field, Field, [Field; 5]) {
    main(
        w.bound,
        fixtures::TIME_WORD,
        w.ks_root,
        fixtures::HOOK_ROOT,
        w.cx,
        w.cy,
        w.ak,
        w.nk,
        w.owner_tag,
        w.ks,
        w.c_mint,
        w.a,
        w.index_a,
        w.path_a,
        w.b,
        w.blind_b,
        w.index_b,
        w.path_b,
        w.r,
        w.z,
        w.out,
        w.eph,
        w.blind_out,
    )
}

#[test]
fn kat_join_under_one_compliance_key() {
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
    w.b.owner = fixtures::payee_owner();
    w.path_a[1] = w.b.leaf();
    let _ = run(signed(w));
}

#[test(should_fail_with = "join inputs must be strictly index-ordered")]
fn rejects_reversed_inputs() {
    let w = unsigned();
    let mut s = w;
    s.a = w.b;
    s.index_a = w.index_b;
    s.path_a = w.path_b;
    s.b = w.a;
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

// One index on both sides: the gap index_b - index_a - 1 wraps to p - 1.
#[test(should_fail_with = "join inputs must be strictly index-ordered")]
fn rejects_one_index_twice() {
    let mut w = unsigned();
    w.b = w.a;
    w.index_b = w.index_a;
    w.path_b = w.path_a;
    w.out.parents = pack_parents(1, 1);
    let _ = run(signed(w));
}

// The largest honest gap: index 0 and index 2^32 - 1, which meet only at the root.
#[test]
fn joins_the_first_and_the_last_index() {
    let w = unsigned();
    let last: Field = 0xffffffff;
    let mut s = w;
    s.index_a = 0;
    s.index_b = last;
    let mut node_a = w.a.leaf();
    let mut node_b = w.b.leaf();
    for i in 0..TREE_DEPTH - 1 {
        s.path_a[i] = (0x100 + i) as Field;
        s.path_b[i] = (0x200 + i) as Field;
        node_a = sponge::hash(0, [node_a, s.path_a[i], i as Field]);
        node_b = sponge::hash(0, [s.path_b[i], node_b, i as Field]);
    }
    s.path_a[TREE_DEPTH - 1] = node_b;
    s.path_b[TREE_DEPTH - 1] = node_a;
    s.out.parents = pack_parents(0, last);
    let (_, _, root, _, _, _) = run(signed(s));
    assert(root == sponge::hash(0, [node_a, node_b, (TREE_DEPTH - 1) as Field]));
}

#[test]
fn joins_two_notes_minted_under_a_rotated_key() {
    let w = signed(rotated(unsigned()));
    let (nf_a, nf_b, _, _, _, _) = run(w);
    let nk = grumpkin::fixed_base(fixtures::SPENDER_NK);
    assert(
        nf_a == keys::nullifier_from_compliance(ROTATED_COMPLIANCE_SECRET, nk.x, nk.y, 0x0a11ce, 1),
    );
    assert(
        nf_b == keys::nullifier_from_compliance(ROTATED_COMPLIANCE_SECRET, nk.x, nk.y, 0x0b0b1e, 2),
    );
}

// A note minted before a compliance key rotation joins a newer one only after a self-mint under the current key.
#[test(should_fail_with = "C_mint is not the key the note committed")]
fn rejects_inputs_minted_under_two_compliance_keys() {
    let mut w = unsigned();
    w.a.c_mint_x = grumpkin::fixed_base(ROTATED_COMPLIANCE_SECRET).x;
    let _ = run(signed(with_paths(w)));
}

#[test(should_fail_with = "C_mint is not the key the note committed")]
fn rejects_the_current_key_for_rotated_notes() {
    let mut w = rotated(unsigned());
    w.c_mint = fixtures::compliance_pk();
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
    w.out.owner = fixtures::payee_owner();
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

global KAT_NF_A: Field = 0x275061f24d636145d25ef0756a414096f5da1ec2e72f18859f8d0b1562b6d2b4;
global KAT_NF_B: Field = 0x0090adae1941ac0605a397aad74e032f8a6f81ddcf72890b4bbd07fa706ba2a4;
global KAT_ROOT: Field = 0x0eb3b17f146a4922c917d687b65bf7e3d29e999f03f59e402c923b9009c7bf58;
global KAT_OUT_LEAF: Field = 0x0c9e8d0f7927d0a45cc6a620faef4eee6e31f75b375a643208d3ade864f4788f;
global KAT_CEK: Field = 0x0e4a6160bbcdd5e1dca7158a7c928f11dc8914765bedd73deb0f0f6d2ceceaf2;
global KAT_OUT_CT_4: Field = 0x0851b449b72c1e32da91712688bf770438d401f24e3ecf0bc940b43cf53380c4;

#[test]
fn an_account_owner_joins_inputs_under_two_blinds() {
    let w = signed(account(unsigned()));
    let (nf_a, nf_b, _, out_leaf, _, ct) = run(w);
    let nk_d = grumpkin::fixed_base(fixtures::account_nk_d());
    assert(
        nf_a
            == keys::nullifier_from_compliance(
                fixtures::COMPLIANCE_SECRET,
                nk_d.x,
                nk_d.y,
                0x0a11ce,
                1,
            ),
    );
    assert(
        nf_b
            == keys::nullifier_from_compliance(
                fixtures::COMPLIANCE_SECRET,
                nk_d.x,
                nk_d.y,
                0x0b0b1e,
                2,
            ),
    );
    let _ = fixtures::assert_compliance_opens(
        w.out,
        nk_d.x,
        fixtures::eph_pub_other_root(OUT_EPH),
        out_leaf,
        ct,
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

#[test(should_fail_with = "spender does not own this note")]
fn an_account_cannot_join_another_accounts_note() {
    let mut w = account(unsigned());
    w.b.owner = keys::account_owner(
        keys::handle(fixtures::account_id() + 1, BLIND_B),
        grumpkin::fixed_base(fixtures::account_nk_d()).x,
        fixtures::account_tag(),
    );
    w.path_a[1] = w.b.leaf();
    let _ = run(signed(w));
}

#[test(should_fail_with = "join output must return to the spender")]
fn an_account_join_output_to_another_account_is_refused() {
    let mut w = account(unsigned());
    w.out.owner = keys::account_owner(
        keys::handle(fixtures::account_id() + 1, BLIND_OUT),
        grumpkin::fixed_base(fixtures::account_nk_d()).x,
        fixtures::account_tag(),
    );
    let _ = run(signed(w));
}

// A join merges only notes under one owner tag, and its output keeps it.
#[test(should_fail_with = "spender does not own this note")]
fn a_join_refuses_a_second_input_under_another_owner_tag() {
    let mut w = unsigned();
    w.b.owner = keys::owner(
        fixtures::spender_ak(),
        grumpkin::fixed_base(fixtures::SPENDER_NK).x,
        fixtures::SPENDER_TAG + 1,
    );
    w.path_a[1] = w.b.leaf();
    let _ = run(signed(w));
}

#[test(should_fail_with = "join output must return to the spender")]
fn a_join_output_under_another_owner_tag_is_refused() {
    let mut w = unsigned();
    w.out.owner = keys::owner(
        fixtures::spender_ak(),
        grumpkin::fixed_base(fixtures::SPENDER_NK).x,
        fixtures::SPENDER_TAG + 1,
    );
    let _ = run(signed(w));
}
