use crate::main;
use ::shared::{grumpkin, keys};
use ::shared::note::Note;
use std::embedded_curve_ops::EmbeddedCurvePoint;

global BOUND: Field = 0x0b0b;
global EPH: Field = 0x0e0e;

struct Witness {
    bound: Field,
    cx: Field,
    cy: Field,
    note: Note,
    is_account: bool,
    ak: EmbeddedCurvePoint,
    handle: Field,
    nk_pub: EmbeddedCurvePoint,
    owner_tag: Field,
    eph: Field,
}

fn honest() -> Witness {
    let c = fixtures::compliance_pk();
    Witness {
        bound: BOUND,
        cx: c.x,
        cy: c.y,
        note: fixtures::output_note(100, fixtures::spender_owner(), 0, EPH),
        is_account: false,
        ak: fixtures::spender_ak(),
        handle: 0,
        nk_pub: grumpkin::fixed_base(fixtures::SPENDER_NK),
        owner_tag: fixtures::SPENDER_TAG,
        eph: EPH,
    }
}

fn run(w: Witness) -> (Field, Field, Field, Field, [Field; 5]) {
    main(
        w.bound,
        w.cx,
        w.cy,
        w.note,
        w.is_account,
        w.ak,
        w.handle,
        w.nk_pub,
        w.owner_tag,
        w.eph,
    )
}

#[test]
fn kat_deposit() {
    let w = honest();
    let (leaf, eph_x, value, asset, ct) = run(w);
    assert(leaf == KAT_LEAF);
    assert(eph_x == grumpkin::fixed_base(EPH).x);
    assert(value == 100);
    assert(asset == fixtures::ASSET);
    assert(ct[0] == KAT_CT_0);
    let _ = fixtures::assert_compliance_opens(
        w.note,
        grumpkin::fixed_base(fixtures::SPENDER_NK).x,
        fixtures::eph_pub_other_root(EPH),
        leaf,
        ct,
    );
}

#[test(should_fail_with = "deposit owner does not match its keys")]
fn rejects_owner_not_bound_to_nk() {
    let mut w = honest();
    w.nk_pub = grumpkin::fixed_base(9);
    let _ = run(w);
}

#[test(should_fail_with = "compliance key not on Grumpkin")]
fn rejects_off_curve_compliance_key() {
    let mut w = honest();
    w.cy += 1;
    let _ = run(w);
}

#[test(should_fail_with = "nullifier key not on Grumpkin")]
fn rejects_off_curve_nk() {
    let mut w = honest();
    w.nk_pub.y += 1;
    let _ = run(w);
}

#[test(should_fail_with = "address authority key not on Grumpkin")]
fn rejects_off_curve_ak() {
    let mut w = honest();
    w.ak.y += 1;
    let _ = run(w);
}

#[test(should_fail_with = "deposit parents must be zero")]
fn rejects_parents() {
    let mut w = honest();
    w.note.parents = 1;
    let _ = run(w);
}

#[test(should_fail_with = "psi not bound to CEK")]
fn rejects_psi_not_from_eph() {
    let mut w = honest();
    w.eph += 1;
    let _ = run(w);
}

#[test(should_fail_with = "output note version unsupported")]
fn rejects_an_unsupported_output_version() {
    let mut w = honest();
    w.note.note_version = 2;
    let _ = run(w);
}

#[test(should_fail_with = "note_type not in {SINGLE, GROUP}")]
fn rejects_unknown_note_type() {
    let mut w = honest();
    w.note.note_type = 2;
    let _ = run(w);
}

#[test(should_fail_with = "output C_mint must be the current compliance key")]
fn rejects_stale_c_mint() {
    let mut w = honest();
    w.note.c_mint_x = grumpkin::fixed_base(0x0c0ffef).x;
    let _ = run(w);
}

#[test(should_fail_with = "ephemeral scalar must be non-zero")]
fn rejects_zero_ephemeral() {
    let mut w = honest();
    w.eph = 0;
    let _ = run(w);
}

#[test]
fn deposit_owner_derives_the_same_owner_as_a_spend() {
    let (owner, nk_x) = keys::owner_of(
        fixtures::spender_ak(),
        fixtures::SPENDER_NK,
        fixtures::SPENDER_TAG,
    );
    assert(owner == fixtures::spender_owner());
    assert(nk_x == grumpkin::fixed_base(fixtures::SPENDER_NK).x);
}

#[test(should_fail_with = "output rule slot must be zero")]
fn rejects_a_rule_on_the_deposit() {
    let mut w = honest();
    w.note.conditions_hash = fixtures::timelock_rule();
    let _ = run(w);
}

global KAT_LEAF: Field = 0x030f7e7769f5732e8833acd1f9ea6be98a2cc677cc3c355c934551ea8fa2b870;
global KAT_CT_0: Field = 0x187e84ebcf8d6d1e22101a3e0389416c99e87d025bc9f1a11ec66bc59c2b57fe;

// A deposit to one of the depositor's own account addresses: the owner opens to the address handle and NK_d.x, and no
// AK is involved (an account's signing key lives in its keystore leaf).
fn to_account(w: Witness) -> Witness {
    let mut a = w;
    a.is_account = true;
    a.handle = keys::handle(fixtures::account_id(), fixtures::ACCOUNT_BLIND);
    a.ak = EmbeddedCurvePoint { x: 0, y: 0 };
    a.nk_pub = grumpkin::fixed_base(fixtures::account_nk_d());
    a.owner_tag = fixtures::account_tag();
    a.note.owner = fixtures::account_owner();
    a
}

#[test]
fn a_deposit_to_an_account_address() {
    let _ = run(to_account(honest()));
}

#[test(should_fail_with = "deposit owner does not match its keys")]
fn a_deposit_to_an_account_address_refuses_another_handle() {
    let mut w = to_account(honest());
    w.handle += 1;
    let _ = run(w);
}

#[test(should_fail_with = "deposit owner does not match its keys")]
fn a_key_deposit_refuses_an_account_owner() {
    let mut w = to_account(honest());
    w.is_account = false;
    w.ak = fixtures::spender_ak();
    let _ = run(w);
}

// The owner commits to the address's owner tag: a deposit under another tag, or none, is refused, for both owner kinds.
#[test(should_fail_with = "deposit owner does not match its keys")]
fn a_deposit_refuses_another_owner_tag() {
    let mut w = honest();
    w.owner_tag += 1;
    let _ = run(w);
}

#[test(should_fail_with = "deposit owner does not match its keys")]
fn a_deposit_to_an_account_address_refuses_another_owner_tag() {
    let mut w = to_account(honest());
    w.owner_tag = fixtures::SPENDER_TAG;
    let _ = run(w);
}

#[test(should_fail_with = "owner tag must be non-zero")]
fn a_deposit_refuses_a_zero_owner_tag() {
    let mut w = honest();
    w.owner_tag = 0;
    w.note.owner = keys::owner(w.ak, w.nk_pub.x, 0);
    let _ = run(w);
}
