// T = C + G is an ordinary compliance key to the circuits: today's KEM and deposit accept it unchanged.
// TS twin: packages/wallets/src/experimental/compliance/twoChamber.ts.
use ::ecdh::{bjj::BJJ, ECDHTrait, Point};
use ::shared::mint;
use poseidon::poseidon2::Poseidon2;

// keccak256("hisoka.psi.v1") % BN254_Fr, as in shared.
global PSI_DOMAIN: Field = 0x138d495e7a5c1b3f504318dd6cfcf0a7cf7bb6d69cf9eadb049cc35d6831ef5b;

// C = 0x1234 * B8, G = 0x5678 * B8.
fn kat_t() -> Point {
    Point {
        x: 0x11b415744ff6d8485df92f021efc64e7a96bb2719cea9d39880003f6ef7eb5a5,
        y: 0x1d159578127bdc2094696a0e8f8568c119a289579a47410a9fe75d8c82b01be7,
    }
}

#[test]
fn kat_two_chamber_cek_matches_ts() {
    let t = kat_t();
    mint::assert_valid_compliance_pk(t);
    assert(
        BJJ::new(0x9abc).derive_shared_key(t)
            == 0x09d415fb089d5862038e2f65f5b10055110299606025cc0d987cf3ce50fc2869,
    );
    assert(
        BJJ::new(0x9abc).derive_shared_key(t)
            != 0x1c42dd61baad6871680632bce76e3d0c0523d09bafce03587ac50ff96527aa67,
        "the committee half alone must not give the CEK",
    );
}

#[test]
fn deposit_under_t_needs_no_circuit_change() {
    let t = kat_t();
    let mut note = ::shared::test_fixtures::fixture_note();
    note.psi = Poseidon2::hash([BJJ::new(8).derive_shared_key(t), PSI_DOMAIN], 2);
    let _ = mint::mint_deposit(note, 8, t);
}

#[test(should_fail_with = "psi not bound to CEK")]
fn reject_note_bound_to_the_committee_half_only() {
    let c = Point {
        x: 0x04771efd70c5a80a5d126bc32938ef618a7f94c605a6f9380edaf1341c7476eb,
        y: 0x07ec87859187550f7a9d39db03cf3f7cfb177cdab742f70fe80540868632064f,
    };
    let mut note = ::shared::test_fixtures::fixture_note();
    note.psi = Poseidon2::hash([BJJ::new(8).derive_shared_key(c), PSI_DOMAIN], 2);
    let _ = mint::mint_deposit(note, 8, kat_t());
}
