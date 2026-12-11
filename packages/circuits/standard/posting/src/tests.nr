use crate::main;
use ::shared::{grumpkin, keys, sponge, tags};
use ::shared::note::{leaf_of, Note};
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

// The deposit fixture's note with asset and value left to the pool.
fn honest() -> Witness {
    let c = fixtures::compliance_pk();
    let mut note = fixtures::output_note(0, fixtures::spender_owner(), 0, EPH);
    note.asset_id = 0;
    Witness {
        bound: BOUND,
        cx: c.x,
        cy: c.y,
        note,
        is_account: false,
        ak: fixtures::spender_ak(),
        handle: 0,
        nk_pub: grumpkin::fixed_base(fixtures::SPENDER_NK),
        owner_tag: fixtures::SPENDER_TAG,
        eph: EPH,
    }
}

fn run(w: Witness) -> (Field, Field, [Field; 5]) {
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

// Same vectors in wallets note.test.ts. Compliance opens the posted core from c, the public eph_x and core, and,
// after the pool adds asset and value, the completed note, whose leaf is the deposit fixture's leaf.
#[test]
fn kat_posting_and_its_completion() {
    let w = honest();
    let (core, eph_x, ct) = run(w);
    assert(core == KAT_CORE);
    assert(eph_x == grumpkin::fixed_base(EPH).x);
    assert(ct == KAT_CT);

    let cek = grumpkin::ecdh_x(
        fixtures::COMPLIANCE_SECRET,
        fixtures::eph_pub_other_root(EPH),
    );
    let nk_x = grumpkin::fixed_base(fixtures::SPENDER_NK).x;
    let head = w.note.packed_head();
    let posted = sponge::decrypt(tags::ENC_CORE, cek, core, ct);
    assert(posted == [head[0], head[1], 0, fixtures::spender_owner(), nk_x]);

    let mut full = w.note;
    full.asset_id = fixtures::ASSET;
    full.value = 100;
    let mut completed = ct;
    completed[0] += fixtures::ASSET;
    completed[1] += 100;
    let full_head = full.packed_head();
    assert(
        sponge::decrypt(tags::ENC_CORE, cek, core, completed)
            == [full_head[0], full_head[1], 0, fixtures::spender_owner(), nk_x],
    );
    assert(leaf_of(core, fixtures::ASSET, 100) == full.leaf());
    assert(full.leaf() == KAT_DEPOSIT_LEAF);
}

#[test(should_fail_with = "a partial note leaves its asset to the pool")]
fn rejects_an_asset_in_the_posted_core() {
    let mut w = honest();
    w.note.asset_id = fixtures::ASSET;
    let _ = run(w);
}

#[test(should_fail_with = "a partial note leaves its value to the pool")]
fn rejects_a_value_in_the_posted_core() {
    let mut w = honest();
    w.note.value = 1;
    let _ = run(w);
}

#[test(should_fail_with = "posting owner does not match its keys")]
fn rejects_owner_not_bound_to_nk() {
    let mut w = honest();
    w.nk_pub = grumpkin::fixed_base(9);
    let _ = run(w);
}

#[test(should_fail_with = "posting parents must be zero")]
fn rejects_parents() {
    let mut w = honest();
    w.note.parents = 1;
    let _ = run(w);
}

#[test(should_fail_with = "output rule slot must be zero")]
fn rejects_a_rule_on_the_posted_core() {
    let mut w = honest();
    w.note.conditions_hash = fixtures::timelock_rule();
    let _ = run(w);
}

#[test(should_fail_with = "psi not bound to CEK")]
fn rejects_psi_not_from_eph() {
    let mut w = honest();
    w.eph += 1;
    let _ = run(w);
}

#[test(should_fail_with = "output C_mint must be the current compliance key")]
fn rejects_stale_c_mint() {
    let mut w = honest();
    w.note.c_mint_x = grumpkin::fixed_base(0x0c0ffef).x;
    let _ = run(w);
}

#[test(should_fail_with = "output note version unsupported")]
fn rejects_an_unsupported_version() {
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

#[test(should_fail_with = "ephemeral scalar must be non-zero")]
fn rejects_zero_ephemeral() {
    let mut w = honest();
    w.eph = 0;
    let _ = run(w);
}

#[test(should_fail_with = "compliance key not on Grumpkin")]
fn rejects_off_curve_compliance_key() {
    let mut w = honest();
    w.cy += 1;
    let _ = run(w);
}

#[test(should_fail_with = "address authority key not on Grumpkin")]
fn rejects_off_curve_ak() {
    let mut w = honest();
    w.ak.y += 1;
    let _ = run(w);
}

#[test(should_fail_with = "nullifier key not on Grumpkin")]
fn rejects_off_curve_nk() {
    let mut w = honest();
    w.nk_pub.y += 1;
    let _ = run(w);
}

global KAT_CORE: Field = 0x2852ba3d7eb240b45e753a59dfdb8959196d42f9fbe1bd3b560fe1fb88f6300a;
global KAT_CT: [Field; 5] = [
    0x21b4318d9dbc8555ac9f69c73ebbf31556a82d3ca6cf3d826e8dcdce9fcaded2,
    0x26a1ed892b1807663af7b62cb20a7654b8f73167136bbdb20b0a0b8b33c79909,
    0x0546ce5326382f4f3d5af29998c5fada2ef1a6412b91d9f1c3e658545b3d751a,
    0x0afd4df2936e2d748a0665583b965eadf0307fad5ce19cacdd5d0f9d964e8799,
    0x01d9245e652460de989f8fa463a3ce432b2d3e3ed27a613dc6372dd821887597,
];
global KAT_DEPOSIT_LEAF: Field = 0x030f7e7769f5732e8833acd1f9ea6be98a2cc677cc3c355c934551ea8fa2b870;

// A posting to one of the depositor's own account addresses: the owner opens to the address handle and NK_d.x, and no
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
fn a_posting_to_an_account_address() {
    let _ = run(to_account(honest()));
}

#[test(should_fail_with = "posting owner does not match its keys")]
fn a_posting_to_an_account_address_refuses_another_handle() {
    let mut w = to_account(honest());
    w.handle += 1;
    let _ = run(w);
}

#[test(should_fail_with = "posting owner does not match its keys")]
fn a_key_posting_refuses_an_account_owner() {
    let mut w = to_account(honest());
    w.is_account = false;
    w.ak = fixtures::spender_ak();
    let _ = run(w);
}

// The owner commits to the address's owner tag: a posting under another tag, or none, is refused, for both owner kinds.
#[test(should_fail_with = "posting owner does not match its keys")]
fn a_posting_refuses_another_owner_tag() {
    let mut w = honest();
    w.owner_tag += 1;
    let _ = run(w);
}

#[test(should_fail_with = "posting owner does not match its keys")]
fn a_posting_to_an_account_address_refuses_another_owner_tag() {
    let mut w = to_account(honest());
    w.owner_tag = fixtures::SPENDER_TAG;
    let _ = run(w);
}

#[test(should_fail_with = "owner tag must be non-zero")]
fn a_posting_refuses_a_zero_owner_tag() {
    let mut w = honest();
    w.owner_tag = 0;
    w.note.owner = keys::owner(w.ak, w.nk_pub.x, 0);
    let _ = run(w);
}
