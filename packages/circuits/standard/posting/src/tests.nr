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

global KAT_CORE: Field = 0x2caf6420e90465891cb9a618b10f56da97243085e42dd0e2795e2af516a0bc64;
global KAT_CT: [Field; 5] = [
    0x141370e76ebc060c951d63675022b07941f62a118f3ebb359be4c9227a644bfc,
    0x2fb59cbb3727a0321ac20a08b879b631b9f80177bb3f24877abc923ecae8e597,
    0x050934b5ee49281fad670dbd6be2a9cb25f50f44d137cfbe205aca7dee3bfbe7,
    0x204a03fb9e9e69a760b4c42a27f585dc597231a1c93620fd57c16b9f36e7f2b3,
    0x146387deac87d3e9835d89daddfdba8e41983e9947e2237b87829b713a5bba82,
];
global KAT_DEPOSIT_LEAF: Field = 0x144d98653117687bc9751dc7b040d562f550d4bdbb8aa45bced31b012e458cb9;

// A posting to one of the depositor's own account addresses: the owner opens to the address handle and NK_d.x, and no
// AK is involved (an account's signing key lives in its keystore leaf).
fn to_account(w: Witness) -> Witness {
    let mut a = w;
    a.is_account = true;
    a.handle = keys::handle(fixtures::account_id(), fixtures::ACCOUNT_BLIND);
    a.ak = EmbeddedCurvePoint { x: 0, y: 0 };
    a.nk_pub = grumpkin::fixed_base(fixtures::account_nk_d());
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
