use crate::{claim_memo_id, main};
use ::shared_v2::{fixtures, grumpkin, message, sponge};
use ::shared_v2::note::NoteV2;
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
    note: NoteV2,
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
fn kat_public_claim_v2() {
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
            ::shared_v2::tags::OWNER,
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

#[test(should_fail_with = "output is not a v2 note")]
fn rejects_a_v1_output() {
    let mut w = honest();
    w.note.note_version = 1;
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

global KAT_MEMO_ID: Field = 0x1b0d33a94552f1f24a31c45c9c1d70801d4fc91f4142e6f1d29b1d06c0bd290e;
global KAT_LEAF: Field = 0x07a79e94e532f1b97d39dd61d115c4055970ac24b29ceafc08d4dfed2a7357d6;
global KAT_CT_0: Field = 0x1058a0ffef07c0cce4abd4460b2a03993d695fb5e45d071fe484e7d5564e5be9;
global KAT_CT_4: Field = 0x1da9113450c1a7be1c3d7145f7a4580058b6b7f7f6bc3f5c33d956dbbd5d05ae;
// Computed by wallets notev2 claimMessage.
global KAT_CLAIM_MESSAGE: Field =
    0x2cf1a225e35c15837654220fd6f30cec97a34231ba64eeaf68a995c1395df9f9;
