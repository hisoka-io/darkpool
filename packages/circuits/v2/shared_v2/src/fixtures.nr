//! Deterministic witness builders for the v2 circuit tests and golden vectors. Byte-identical TS builders pin the
//! same literals; changing any value here moves every v2 KAT.
use crate::grumpkin;
use crate::keys;
use crate::note::{NOTE_VERSION, NoteV2};
use std::embedded_curve_ops::EmbeddedCurvePoint;

pub global COMPLIANCE_SECRET: Field = 0x0c0ffee;
// ask = 1 lets a test sign natively: z = k + e is the exact mod-q value whenever k + e < p (checked in sign).
pub global SPENDER_ASK: Field = 1;
pub global SPENDER_NK: Field = 8;
pub global PAYEE_ASK: Field = 11;
pub global PAYEE_NK: Field = 13;
pub global PAYEE_VIEW: Field = 17;
pub global ASSET: Field = 0x11234567890123456789012345678901234567890;

pub fn compliance_pk() -> EmbeddedCurvePoint {
    grumpkin::fixed_base(COMPLIANCE_SECRET)
}

pub fn spender_ak() -> EmbeddedCurvePoint {
    grumpkin::fixed_base(SPENDER_ASK)
}

pub fn spender_owner() -> Field {
    keys::owner(spender_ak(), grumpkin::fixed_base(SPENDER_NK).x)
}

pub fn payee_ak() -> EmbeddedCurvePoint {
    grumpkin::fixed_base(PAYEE_ASK)
}

pub fn payee_nk_x() -> Field {
    grumpkin::fixed_base(PAYEE_NK).x
}

pub fn payee_view() -> EmbeddedCurvePoint {
    grumpkin::fixed_base(PAYEE_VIEW)
}

pub fn note(value: u128, owner: Field, psi: Field, parents: Field, c_mint_x: Field) -> NoteV2 {
    NoteV2 {
        note_version: NOTE_VERSION,
        asset_id: ASSET,
        note_type: 0,
        conditions_hash: 0,
        value,
        owner,
        psi,
        parents,
        c_mint_x,
    }
}

// An output note whose psi is bound to the CEK of eph under the fixture compliance key.
pub fn output_note(value: u128, owner: Field, parents: Field, eph: Field) -> NoteV2 {
    let c = compliance_pk();
    note(
        value,
        owner,
        keys::psi(grumpkin::ecdh_x(eph, c)),
        parents,
        c.x,
    )
}

// Signs m under AK = G with nonce k; fails if k + e wraps mod p, where the Field sum would not be the mod-q z.
pub fn sign_unit(m: Field, k: Field) -> (EmbeddedCurvePoint, Field) {
    let r = grumpkin::fixed_base(k);
    let z = k + grumpkin::challenge(r, spender_ak(), m);
    assert(!z.lt(k), "fixture nonce wraps mod p; pick another k");
    (r, z)
}

#[test]
fn unit_signature_verifies_and_tampering_fails() {
    let (r, z) = sign_unit(0x1234, 5);
    grumpkin::assert_schnorr(spender_ak(), r, z, 0x1234);
}

#[test(should_fail_with = "spend signature invalid")]
fn signature_rejects_other_message() {
    let (r, z) = sign_unit(0x1234, 5);
    grumpkin::assert_schnorr(spender_ak(), r, z, 0x1235);
}

#[test(should_fail_with = "spend signature invalid")]
fn signature_rejects_z_plus_one() {
    let (r, z) = sign_unit(0x1234, 5);
    grumpkin::assert_schnorr(spender_ak(), r, z + 1, 0x1234);
}

#[test(should_fail_with = "spend signature invalid")]
fn signature_rejects_negated_r() {
    let (r, z) = sign_unit(0x1234, 5);
    grumpkin::assert_schnorr(
        spender_ak(),
        EmbeddedCurvePoint { x: r.x, y: -r.y },
        z,
        0x1234,
    );
}

#[test(should_fail_with = "spend signature invalid")]
fn signature_rejects_negated_key() {
    let (r, z) = sign_unit(0x1234, 5);
    let ak = spender_ak();
    grumpkin::assert_schnorr(EmbeddedCurvePoint { x: ak.x, y: -ak.y }, r, z, 0x1234);
}

#[test(should_fail_with = "spend signature invalid")]
fn signature_rejects_other_key() {
    let (r, z) = sign_unit(0x1234, 5);
    grumpkin::assert_schnorr(payee_ak(), r, z, 0x1234);
}
