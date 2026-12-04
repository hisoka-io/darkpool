use crate::{claim_memo_id, main};
use ::shared::{grumpkin, message, sponge};
use ::shared::note::Note;
use std::embedded_curve_ops::EmbeddedCurvePoint;

global BOUND: Field = 0x0b0b;
global EPH: Field = 0x0e0e;
global NONCE: Field = 0x0d0d;
global SALT: Field = 0x5a17;
global TIMELOCK: Field = 1000;
global VALUE: u128 = 100;
global TWO_POW_64: Field = 18446744073709551616;

struct Witness {
    memo_id: Field,
    bound: Field,
    cx: Field,
    cy: Field,
    now: Field,
    value: u128,
    asset_id: Field,
    timelock: Field,
    salt: Field,
    ak: EmbeddedCurvePoint,
    nk_pub: EmbeddedCurvePoint,
    r: EmbeddedCurvePoint,
    z: Field,
    note: Note,
    eph: Field,
}

// A memo posted to the fixture spender, claimed at `now`, unsigned.
fn unsigned(value: u128, timelock: Field, now: Field) -> Witness {
    let c = fixtures::compliance_pk();
    let owner = fixtures::spender_owner();
    Witness {
        memo_id: claim_memo_id(value, fixtures::ASSET, timelock, owner, SALT),
        bound: BOUND,
        cx: c.x,
        cy: c.y,
        now,
        value,
        asset_id: fixtures::ASSET,
        timelock,
        salt: SALT,
        ak: fixtures::spender_ak(),
        nk_pub: grumpkin::fixed_base(fixtures::SPENDER_NK),
        r: c,
        z: 0,
        note: fixtures::output_note(value, owner, 0, EPH),
        eph: EPH,
    }
}

fn signed(w: Witness) -> Witness {
    let mut s = w;
    let (r, z) = fixtures::sign_unit(message::claim(w.memo_id, w.note.leaf(), w.bound), NONCE);
    s.r = r;
    s.z = z;
    s
}

fn honest() -> Witness {
    signed(unsigned(VALUE, TIMELOCK, TIMELOCK + 1))
}

fn run(w: Witness) -> (Field, Field, [Field; 5]) {
    main(
        w.memo_id,
        w.bound,
        w.cx,
        w.cy,
        w.now,
        w.value,
        w.asset_id,
        w.timelock,
        w.salt,
        w.ak,
        w.nk_pub,
        w.r,
        w.z,
        w.note,
        w.eph,
    )
}

#[test]
fn kat_public_claim() {
    let w = honest();
    assert(w.memo_id == KAT_MEMO_ID);
    let (leaf, eph_x, ct) = run(w);
    assert(leaf == KAT_LEAF);
    assert(message::claim(KAT_MEMO_ID, KAT_LEAF, BOUND) == KAT_CLAIM_MESSAGE);
    assert(ct[0] == KAT_CT_0);
    assert(ct[4] == KAT_CT_4);
    assert(eph_x == grumpkin::fixed_base(EPH).x);
    let pt = sponge::decrypt(grumpkin::ecdh_x(EPH, fixtures::compliance_pk()), ct);
    assert(pt[0] == w.note.packed_head()[0]);
    assert(pt[1] == VALUE as Field);
    assert(pt[3] == fixtures::spender_owner());
    assert(pt[4] == grumpkin::fixed_base(fixtures::SPENDER_NK).x);
}

#[test]
fn accepts_a_claim_at_the_timelock_and_without_one() {
    let _ = run(signed(unsigned(VALUE, TIMELOCK, TIMELOCK)));
    let _ = run(signed(unsigned(VALUE, 0, 0)));
}

#[test(should_fail_with = "timelock has not expired")]
fn rejects_a_claim_before_the_timelock() {
    let _ = run(signed(unsigned(VALUE, TIMELOCK, TIMELOCK - 1)));
}

// 2^64 truncates to 0 as u64; the range check keeps such a memo locked rather than open.
#[test(should_fail)]
fn rejects_a_timelock_above_64_bits() {
    let _ = run(signed(unsigned(VALUE, TWO_POW_64, 0)));
}

#[test(should_fail)]
fn rejects_a_timestamp_above_64_bits() {
    let _ = run(signed(unsigned(VALUE, TIMELOCK, TWO_POW_64 + TIMELOCK)));
}

#[test(should_fail_with = "memo id mismatch")]
fn rejects_a_wrong_salt() {
    let mut w = honest();
    w.salt += 1;
    let _ = run(w);
}

#[test(should_fail_with = "memo id mismatch")]
fn rejects_another_authority_key() {
    let mut w = honest();
    w.ak = fixtures::payee_ak();
    let _ = run(w);
}

#[test(should_fail_with = "memo id mismatch")]
fn rejects_another_nullifier_key() {
    let mut w = honest();
    w.nk_pub = grumpkin::fixed_base(fixtures::PAYEE_NK);
    let _ = run(w);
}

#[test(should_fail_with = "nullifier key not on Grumpkin")]
fn rejects_an_off_curve_nullifier_key() {
    let mut w = honest();
    w.nk_pub.y += 1;
    let _ = run(w);
}

#[test(should_fail_with = "compliance key not on Grumpkin")]
fn rejects_an_off_curve_compliance_key() {
    let mut w = honest();
    w.cy += 1;
    let _ = run(w);
}

#[test(should_fail_with = "claim value must be non-zero")]
fn rejects_a_zero_value_memo() {
    let _ = run(signed(unsigned(0, TIMELOCK, TIMELOCK)));
}

#[test(should_fail_with = "claim value mismatch")]
fn rejects_value_inflation() {
    let mut w = honest();
    w.note = fixtures::output_note(VALUE + 1, fixtures::spender_owner(), 0, EPH);
    let _ = run(signed(w));
}

#[test(should_fail_with = "claim asset mismatch")]
fn rejects_another_asset() {
    let mut w = honest();
    w.note.asset_id += 1;
    let _ = run(signed(w));
}

#[test(should_fail_with = "claim must mint to the memo owner")]
fn rejects_redirecting_the_output() {
    let mut w = honest();
    w.note = fixtures::output_note(
        VALUE,
        sponge::hash(
            ::shared::tags::OWNER,
            [fixtures::payee_ak().x, fixtures::payee_ak().y, fixtures::payee_nk_x()],
        ),
        0,
        EPH,
    );
    let _ = run(signed(w));
}

#[test(should_fail_with = "claim parents must be zero")]
fn rejects_parents() {
    let mut w = honest();
    w.note.parents = 1;
    let _ = run(signed(w));
}

#[test(should_fail_with = "output rule slot must be zero")]
fn rejects_a_rule_on_the_output() {
    let mut w = honest();
    w.note.conditions_hash = 1;
    let _ = run(signed(w));
}

#[test(should_fail_with = "output C_mint must be the current compliance key")]
fn rejects_a_stale_c_mint() {
    let mut w = honest();
    w.note.c_mint_x = grumpkin::fixed_base(0x0c0ffef).x;
    let _ = run(signed(w));
}

#[test(should_fail_with = "output note version unsupported")]
fn rejects_an_unsupported_output_version() {
    let mut w = honest();
    w.note.note_version = 2;
    let _ = run(signed(w));
}

// The payer knows the memo preimage; re-encrypting under its own ephemeral changes the leaf the owner signed.
#[test(should_fail_with = "spend signature invalid")]
fn rejects_a_claim_under_an_ephemeral_the_owner_did_not_sign() {
    let mut w = honest();
    w.eph = EPH + 1;
    w.note = fixtures::output_note(VALUE, fixtures::spender_owner(), 0, EPH + 1);
    let _ = run(w);
}

#[test(should_fail_with = "spend signature invalid")]
fn rejects_a_signature_over_other_bound_params() {
    let mut w = honest();
    w.bound += 1;
    let _ = run(w);
}

#[test(should_fail_with = "spend signature invalid")]
fn rejects_a_signature_over_another_memo() {
    let mut w = signed(unsigned(VALUE, TIMELOCK, TIMELOCK + 1));
    let other = signed(unsigned(VALUE, 0, TIMELOCK + 1));
    w.r = other.r;
    w.z = other.z;
    let _ = run(w);
}

#[test(should_fail_with = "spend signature invalid")]
fn rejects_an_unsigned_claim() {
    let _ = run(unsigned(VALUE, TIMELOCK, TIMELOCK + 1));
}

global KAT_MEMO_ID: Field = 0x043134f11eafc9ec95c329419ceec2250f5b094d9c8c4bbb2290ef4ebc6c8f9b;
global KAT_LEAF: Field = 0x144d98653117687bc9751dc7b040d562f550d4bdbb8aa45bced31b012e458cb9;
global KAT_CT_0: Field = 0x0efcd63636f003a38857107a79f5a6250f202d45a71927abefea88cc71063163;
global KAT_CT_4: Field = 0x175cc1065e6471c55146124b65c9e2fae5edee8ec0135573ec6573843c1b55b2;
// Computed by wallets note claimMessage.
global KAT_CLAIM_MESSAGE: Field =
    0x1ef3bb99f16fcc9fbe55d90a9f3813b7d2a00417a3f883303e1bbcd1abf4c8b1;
