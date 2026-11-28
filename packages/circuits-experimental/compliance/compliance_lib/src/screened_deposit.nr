use crate::screening::{self, Attestation, DepositFacts, GPoint};
use ::ecdh::{ECDHTrait, Point};
use ::shared::mint;
use ::shared::note::Note;

pub struct ScreenedDeposit {
    pub leaf: Field,
    pub eph_pub_x: Field,
    pub value: Field,
    pub asset_id: Field,
    pub ciphertext: [Field; 7],
    pub rule_commit: Field,
}

// Today's deposit plus the screened tier, stamped as a hiding ripening rule bound to the contract-computed origin.
// Under the v2 format the rule fills the note's conditions slot instead of a separate output; the gate cost is the
// same hash.
pub fn screened_deposit<let N: u32>(
    compliance_pk: Point,
    screener_set: Field,
    origin: Field,
    deposit_nonce: u64,
    now: u64,
    note: Note,
    eph: Field,
    keys: [GPoint; N],
    atts: [Attestation; N],
) -> ScreenedDeposit {
    mint::assert_valid_compliance_pk(compliance_pk);
    assert(note.parents == 0, "deposit output parents must be zero");
    assert(origin != 0, "origin must be non-zero");
    let minted = mint::mint_deposit(note, eph, compliance_pk);

    let facts = DepositFacts {
        origin,
        deposit_nonce: deposit_nonce as Field,
        asset_id: note.asset_id,
        value: note.value as Field,
        deposit_binding: minted.eph_pub.x,
    };
    let tier = screening::screened_tier(screener_set, keys, atts, facts, now);
    let ripe = screening::ripe_epoch(now, tier);
    ScreenedDeposit {
        leaf: minted.leaf,
        eph_pub_x: minted.eph_pub.x,
        value: note.value as Field,
        asset_id: note.asset_id,
        ciphertext: minted.ciphertext,
        rule_commit: screening::rule_commit(ripe, origin, screening::rule_blinder(note.psi)),
    }
}

#[test]
fn kat_screened_deposit_keeps_the_deposit_outputs() {
    let d = screened_deposit(
        ::shared::test_fixtures::fixture_compliance_pk(),
        screening::kat::SCREENER_SET,
        0xc0ffee,
        7,
        screening::kat::NOW,
        ::shared::test_fixtures::fixture_note(),
        5,
        screening::kat::keys(),
        screening::kat::atts(),
    );
    assert(d.leaf == 0x09b087f618ba26b56f02ad1438a08cf9681445de37e85771c2e77f3058e0a551);
    assert(d.eph_pub_x == 0x1961ff2315812fd2f3e459a258f5ded2dde68cd35c79c8b9fb443e1860e1fbe4);
    assert(d.rule_commit == 0x0c39a7bbe1286e29a633bdb2a834a5badd459a3a42954012a58de5d003531031);
}

// keccak256("hisoka.psi.v1") % BN254_Fr, as in shared; a well-formed note for eph = 8 (even-y tag).
global PSI_DOMAIN: Field = 0x138d495e7a5c1b3f504318dd6cfcf0a7cf7bb6d69cf9eadb049cc35d6831ef5b;

fn note_for_eph(eph: Field) -> Note {
    let cek = ::ecdh::bjj::BJJ::new(eph).derive_shared_key(
        ::shared::test_fixtures::fixture_compliance_pk(),
    );
    let mut note = ::shared::test_fixtures::fixture_note();
    note.psi = poseidon::poseidon2::Poseidon2::hash([cek, PSI_DOMAIN], 2);
    note
}

#[test]
fn a_fresh_deposit_on_another_eph_is_well_formed() {
    let pk = ::shared::test_fixtures::fixture_compliance_pk();
    let _ = mint::mint_deposit(note_for_eph(8), 8, pk);
}

#[test(should_fail_with = "screener signature invalid")]
fn reject_attestation_replayed_on_another_eph() {
    let _ = screened_deposit(
        ::shared::test_fixtures::fixture_compliance_pk(),
        screening::kat::SCREENER_SET,
        0xc0ffee,
        7,
        screening::kat::NOW,
        note_for_eph(8),
        8,
        screening::kat::keys(),
        screening::kat::atts(),
    );
}

#[test(should_fail_with = "screener signature invalid")]
fn reject_attestation_from_another_origin() {
    let _ = screened_deposit(
        ::shared::test_fixtures::fixture_compliance_pk(),
        screening::kat::SCREENER_SET,
        0xc0ffef,
        7,
        screening::kat::NOW,
        ::shared::test_fixtures::fixture_note(),
        5,
        screening::kat::keys(),
        screening::kat::atts(),
    );
}

// Same payer, same eph, same amount, next deposit: the contract hands the circuit the incremented counter.
#[test(should_fail_with = "screener signature invalid")]
fn reject_attestation_reused_on_the_payers_next_deposit() {
    let _ = screened_deposit(
        ::shared::test_fixtures::fixture_compliance_pk(),
        screening::kat::SCREENER_SET,
        0xc0ffee,
        8,
        screening::kat::NOW,
        ::shared::test_fixtures::fixture_note(),
        5,
        screening::kat::keys(),
        screening::kat::atts(),
    );
}

#[test(should_fail_with = "origin must be non-zero")]
fn reject_zero_origin() {
    let _ = screened_deposit(
        ::shared::test_fixtures::fixture_compliance_pk(),
        screening::kat::SCREENER_SET,
        0,
        7,
        screening::kat::NOW,
        ::shared::test_fixtures::fixture_note(),
        5,
        screening::kat::keys(),
        screening::kat::atts(),
    );
}
