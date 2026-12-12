use crate::{honest_psi, main};
use shared::{grumpkin, keys, mint, spend};
use shared::note::{Note, NOTE_VERSION};
use std::embedded_curve_ops::EmbeddedCurvePoint;

global C_SECRET: Field = 0x0c0ffee;
global EPH: Field = 0x1c8;
global EPH_FORGE: Field = 0xdeadbeef;
global NK: Field = 8;
// The recovery word of the shared owner known answer (shared keys.nr).
global OWNER_TAG: Field = 0x221b8757ee2cae023850ade2621e292302adc3a68359d1db9487eee6ae6838bc;
global INDEX: Field = 5;

fn c_pub() -> EmbeddedCurvePoint {
    grumpkin::fixed_base(C_SECRET)
}

fn note_with_psi(psi: Field) -> Note {
    let nk_x = grumpkin::fixed_base(NK).x;
    Note {
        note_version: NOTE_VERSION,
        asset_id: 0x11234567890123456789012345678901234567890,
        note_type: 0,
        conditions_hash: 0,
        value: 100,
        owner: keys::owner(grumpkin::fixed_base(1), nk_x, OWNER_TAG),
        psi,
        parents: 0,
        c_mint_x: c_pub().x,
    }
}

// The values Prover-honest.toml and Prover-forged.toml carry, recomputed here.
#[test]
fn prover_files_hold_the_honest_and_forged_psi() {
    assert(
        honest_psi(EPH, c_pub())
            == 0x22cccd5c7d60524561cd505e4312c5cc2fda2941f784388158c97eb8ec2b57b4,
    );
    assert(
        honest_psi(EPH_FORGE, c_pub())
            == 0x22503dd94b9bcfac6c25003111c320d371072e8a8107ae1697bc02d471730b7f,
    );
}

#[test]
fn honest_mint_matches_the_ablated_mint() {
    let n = note_with_psi(honest_psi(EPH, c_pub()));
    let nk_x = grumpkin::fixed_base(NK).x;
    let minted = mint::mint_self(n, EPH, c_pub(), nk_x);
    let (leaf, eph_x, ct) = main(n, EPH, c_pub(), nk_x);
    assert((minted.leaf == leaf) & (minted.eph_x == eph_x) & (minted.ciphertext == ct));
}

#[test(should_fail_with = "psi not bound to CEK")]
fn production_mint_refuses_psi_keyed_to_a_second_ephemeral() {
    let n = note_with_psi(honest_psi(EPH_FORGE, c_pub()));
    let _ = mint::mint_self(n, EPH, c_pub(), grumpkin::fixed_base(NK).x);
}

#[test(should_fail_with = "output C_mint must be the current compliance key")]
fn production_mint_refuses_a_stale_compliance_key() {
    let stale = grumpkin::fixed_base(C_SECRET + 1);
    let mut n = note_with_psi(honest_psi(EPH, stale));
    n.c_mint_x = stale.x;
    let _ = mint::mint_self(n, EPH, c_pub(), grumpkin::fixed_base(NK).x);
}

#[test(should_fail_with = "C_mint not on Grumpkin")]
fn a_spend_refuses_an_off_curve_compliance_key() {
    let c = c_pub();
    let _ = spend::input_key(NK, EmbeddedCurvePoint { x: c.x, y: c.y + 1 });
}

// The control: from eph_pub alone the compliance key rebuilds the CEK, the psi, and the owner's nullifier.
#[test]
fn compliance_recovers_the_honest_psi_and_nullifier() {
    let psi = honest_psi(EPH, c_pub());
    let n = note_with_psi(psi);
    let nk_pub = grumpkin::fixed_base(NK);
    let minted = mint::mint_self(n, EPH, c_pub(), nk_pub.x);
    let eph_pub = grumpkin::fixed_base(EPH);
    assert(eph_pub.x == minted.eph_x);
    assert(keys::psi(grumpkin::ecdh_x(C_SECRET, eph_pub)) == n.psi);
    assert(
        keys::nullifier_from_compliance(C_SECRET, nk_pub.x, nk_pub.y, n.psi, INDEX)
            == keys::nullifier(NK, c_pub(), n.psi, INDEX),
    );
}

// The differential and the harm: the forged note passes every other mint check, and the psi the compliance key
// derives from its published ephemeral gives a different nullifier than the one its owner will spend.
#[test]
fn the_forged_note_mints_without_the_binding_and_escapes_compliance() {
    let forged_psi = honest_psi(EPH_FORGE, c_pub());
    let n = note_with_psi(forged_psi);
    let nk_pub = grumpkin::fixed_base(NK);
    let (_, eph_x, _) = main(n, EPH, c_pub(), nk_pub.x);
    assert(eph_x == grumpkin::fixed_base(EPH).x);
    let derived = keys::psi(grumpkin::ecdh_x(C_SECRET, grumpkin::fixed_base(EPH)));
    assert(derived != forged_psi);
    assert(
        keys::nullifier_from_compliance(C_SECRET, nk_pub.x, nk_pub.y, derived, INDEX)
            != keys::nullifier(NK, c_pub(), forged_psi, INDEX),
    );
}
