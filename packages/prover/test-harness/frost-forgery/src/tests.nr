use crate::{assert_schnorr_with_free_challenge, main};
use shared::grumpkin;
use std::embedded_curve_ops::{EmbeddedCurvePoint, EmbeddedCurveScalar, multi_scalar_mul};

// A 2-of-3 FROST-GRUMPKIN-POSEIDON2-v1 group signature from the TS coordinator (wallets frost-grumpkin.test.ts,
// "reproduces the pinned 2-of-3 KAT the Noir fixture verifies").
global MESSAGE: Field = 0x0def;

fn group_key() -> EmbeddedCurvePoint {
    EmbeddedCurvePoint {
        x: 0x11c4052a58dbe4163539f0913237fdd157512259717fe84c58d3487f80e3f0e5,
        y: 0x1bac1d8e57201e1bfd25565d10b123a15303eb1fe932fbc698e65b415eb822b1,
    }
}

fn group_signature() -> (EmbeddedCurvePoint, Field) {
    (
        EmbeddedCurvePoint {
            x: 0x0227ead0656cc461aaf60cc8975e06aa89f49efa4bd4f2c7ef137e281bf81a40,
            y: 0x0e5e66b658f1356d4f71cb612174453d10c2ffb2b648750244d1d1e370bb08f8,
        }, 0x0f015915a8f9dacce1ae2d620b3a99f5f0b83a483f6e7cfa4faa41e251bf2e96,
    )
}

global Z_FORGE: Field = 0x02e3508cb36163fef3481853d79756edf5c2c7565de8094cd5fca125c58dcfe2;
global E_FORGE: Field = 0x00deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbe;

// R = z*G - e*AK for a z and e the forger picked: the group equation holds without any share.
fn forged_r() -> EmbeddedCurvePoint {
    let ak = group_key();
    multi_scalar_mul(
        [EmbeddedCurvePoint::generator(), EmbeddedCurvePoint { x: ak.x, y: -ak.y }],
        [EmbeddedCurveScalar::from_field(Z_FORGE), EmbeddedCurveScalar::from_field(E_FORGE)],
    )
}

#[test]
fn a_ts_2_of_3_group_signature_verifies() {
    let (r, z) = group_signature();
    grumpkin::assert_schnorr(group_key(), r, z, MESSAGE);
}

#[test]
fn prover_forged_toml_holds_the_forged_commitment() {
    let r = forged_r();
    assert(r.x == 0x0e38620331c1ca8d9ded4f0aef00e7150746c97713544a212dce43b6148d9380);
    assert(r.y == 0x18cb3446ef6d5b71802fce0cb4efe7754c4f250b27dba8043e119aca3163b590);
}

#[test(should_fail_with = "spend signature invalid")]
fn a_forged_z_and_e_pair_is_refused() {
    grumpkin::assert_schnorr(group_key(), forged_r(), Z_FORGE, MESSAGE);
}

#[test(should_fail_with = "spend signature invalid")]
fn the_group_signature_on_another_message_is_refused() {
    let (r, z) = group_signature();
    grumpkin::assert_schnorr(group_key(), r, z, MESSAGE + 1);
}

#[test(should_fail_with = "spend signature invalid")]
fn a_negated_commitment_is_refused() {
    let (r, z) = group_signature();
    grumpkin::assert_schnorr(
        group_key(),
        EmbeddedCurvePoint { x: r.x, y: -r.y },
        z,
        MESSAGE,
    );
}

#[test(should_fail_with = "spend signature invalid")]
fn a_negated_group_key_is_refused() {
    let (r, z) = group_signature();
    let ak = group_key();
    grumpkin::assert_schnorr(EmbeddedCurvePoint { x: ak.x, y: -ak.y }, r, z, MESSAGE);
}

#[test(should_fail_with = "signature R not on Grumpkin")]
fn an_off_curve_commitment_is_refused() {
    let (r, z) = group_signature();
    grumpkin::assert_schnorr(
        group_key(),
        EmbeddedCurvePoint { x: r.x, y: r.y + 1 },
        z,
        MESSAGE,
    );
}

#[test(should_fail_with = "authority key not on Grumpkin")]
fn an_off_curve_group_key_is_refused() {
    let (r, z) = group_signature();
    let ak = group_key();
    grumpkin::assert_schnorr(EmbeddedCurvePoint { x: ak.x, y: ak.y + 1 }, r, z, MESSAGE);
}

// The differential: with the challenge a free witness, the forged pair authorises any message.
#[test]
fn the_forged_pair_passes_when_the_challenge_is_free() {
    assert_schnorr_with_free_challenge(group_key(), forged_r(), Z_FORGE, MESSAGE, E_FORGE);
    main(group_key(), MESSAGE + 7, forged_r(), Z_FORGE, E_FORGE);
}
