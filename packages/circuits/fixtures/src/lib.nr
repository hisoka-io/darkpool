//! Deterministic witness builders for the circuit tests and golden vectors. Byte-identical TS builders pin the
//! same literals; changing any value here moves every KAT.
use shared::grumpkin;
use shared::keys;
use shared::note::{Note, NOTE_VERSION};
use shared::{rule, sponge, tags};
use std::embedded_curve_ops::EmbeddedCurvePoint;

pub global COMPLIANCE_SECRET: Field = 0x0c0ffee;
// ask = 1 lets a test sign natively: z = k + e is the exact mod-q value whenever k + e < p (checked in sign).
pub global SPENDER_ASK: Field = 1;
pub global SPENDER_NK: Field = 8;
pub global PAYEE_ASK: Field = 11;
pub global PAYEE_NK: Field = 13;
pub global PAYEE_VIEW: Field = 17;
pub global ASSET: Field = 0x11234567890123456789012345678901234567890;
// Spend statement context words: now 1,900,000,000 with a root stamped an hour earlier, and the launch hook root.
pub global TIME_WORD: Field = 0x713fa4f000000000713fb300;
pub global HOOK_ROOT: Field = 0;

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

pub fn note(value: u128, owner: Field, psi: Field, parents: Field, c_mint_x: Field) -> Note {
    Note {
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
pub fn output_note(value: u128, owner: Field, parents: Field, eph: Field) -> Note {
    let c = compliance_pk();
    note(
        value,
        owner,
        keys::psi(grumpkin::ecdh_x(eph, c)),
        parents,
        c.x,
    )
}

// Compliance opens an output from public data and c alone: the output's eph_pub (either y root, since the shared x
// ignores its sign), leaf and ciphertext. The keystream is keyed by the CEK and the leaf; every plaintext word must
// match the note, and the note must hash to the public leaf.
pub fn assert_compliance_opens<let N: u32>(
    note: Note,
    nk_x: Field,
    eph_pub: EmbeddedCurvePoint,
    leaf: Field,
    ct: [Field; N],
) -> [Field; N] {
    let cek = grumpkin::ecdh_x(COMPLIANCE_SECRET, eph_pub);
    let pt = sponge::decrypt(tags::ENC, cek, leaf, ct);
    let head = note.packed_head();
    assert(pt[0] == head[0], "compliance read a wrong head word 0");
    assert(pt[1] == head[1], "compliance read a wrong head word 1");
    assert(pt[2] == note.conditions_hash, "compliance read a wrong rule word");
    assert(pt[3] == note.owner, "compliance read a wrong owner");
    assert(pt[4] == nk_x, "compliance read a wrong NK.x");
    assert(keys::psi(cek) == note.psi, "compliance CEK does not give the note's psi");
    assert(note.leaf() == leaf, "the opened note does not hash to the public leaf");
    pt
}

// A real rule (a timelock until 1,900,000,000) for the tests that every plain circuit refuses a rule note.
pub fn timelock_rule() -> Field {
    rule::rule_hash(rule::KIND_TIMELOCK, [1900000000, 0, 0, 0, 0, 0, 0, 0])
}

// The negated ephemeral point: what a decryptor recovers from eph_x when it picks the other square root.
pub fn eph_pub_other_root(eph: Field) -> EmbeddedCurvePoint {
    let p = grumpkin::fixed_base(eph);
    EmbeddedCurvePoint { x: p.x, y: -p.y }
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

// z = e - k satisfies z*G - e*G == -R: an x-only comparison would accept it, the full point check must not.
#[test(should_fail_with = "spend signature invalid")]
fn signature_rejects_the_negated_relation() {
    let k: Field = 5;
    let r = grumpkin::fixed_base(k);
    let e = grumpkin::challenge(r, spender_ak(), 0x1234);
    grumpkin::assert_schnorr(spender_ak(), r, e - k, 0x1234);
}

// Signed by the TS signer (wallets note schnorrSign, ask below, nonce 0x5eed, m = 0x0abc).
#[test]
fn verifies_a_ts_signature_under_a_general_key() {
    let ak = grumpkin::fixed_base(
        0x2b9f4d7e61c3a5082f6e4d1c9b7a5e3f1d2c4b6a8e0f9d7c5b3a1e2f4d6c8b0a,
    );
    let r = EmbeddedCurvePoint {
        x: 0x22e54a7c1a5efb19e67dcdff2f7ba984022d228207b79572804432a58dab1a6,
        y: 0x2eb8db9a3b266a86023434a0a2bb5c83d727138a8f22a0082f8e8c867795932a,
    };
    grumpkin::assert_schnorr(
        ak,
        r,
        0x10f685bbf0362095eeecd6b563e294c962648d8fd741c6eb055d959a9c3c10eb,
        0x0abc,
    );
}

// A 2-of-3 FROST-GRUMPKIN-POSEIDON2-v1 group signature made by the TS coordinator (wallets frost-grumpkin.test.ts:
// dealer secret p + 0x3039, signers 1 and 3, m = 0x0def). The circuit sees only the group key.
fn frost_group_key() -> EmbeddedCurvePoint {
    EmbeddedCurvePoint {
        x: 0x11c4052a58dbe4163539f0913237fdd157512259717fe84c58d3487f80e3f0e5,
        y: 0x1bac1d8e57201e1bfd25565d10b123a15303eb1fe932fbc698e65b415eb822b1,
    }
}

fn frost_group_signature() -> (EmbeddedCurvePoint, Field) {
    (
        EmbeddedCurvePoint {
            x: 0x0227ead0656cc461aaf60cc8975e06aa89f49efa4bd4f2c7ef137e281bf81a40,
            y: 0x0e5e66b658f1356d4f71cb612174453d10c2ffb2b648750244d1d1e370bb08f8,
        }, 0x0f015915a8f9dacce1ae2d620b3a99f5f0b83a483f6e7cfa4faa41e251bf2e96,
    )
}

#[test]
fn frost_group_key_is_the_dealer_secret_above_p() {
    let s = std::embedded_curve_ops::EmbeddedCurveScalar::new(
        0x2833e84879b9709143e1f593f000303a,
        0x30644e72e131a029b85045b68181585d,
    );
    assert(std::embedded_curve_ops::fixed_base_scalar_mul(s) == frost_group_key());
}

#[test]
fn verifies_a_ts_frost_2_of_3_group_signature() {
    let (r, z) = frost_group_signature();
    grumpkin::assert_schnorr(frost_group_key(), r, z, 0x0def);
}

#[test(should_fail_with = "spend signature invalid")]
fn frost_group_signature_rejects_other_message() {
    let (r, z) = frost_group_signature();
    grumpkin::assert_schnorr(frost_group_key(), r, z, 0x0df0);
}

#[test(should_fail_with = "spend signature invalid")]
fn frost_group_signature_rejects_a_single_signer_key() {
    let (r, z) = frost_group_signature();
    grumpkin::assert_schnorr(spender_ak(), r, z, 0x0def);
}

// The GJKR Pedersen generator the TS DKG pins (wallets frost/gjkrGrumpkin.ts GJKR_H).
#[test]
fn gjkr_h_is_the_derived_generator() {
    let h: [EmbeddedCurvePoint; 1] =
        std::hash::derive_generators("hisoka.howl.gjkr.h".as_bytes(), 0);
    assert(h[0].x == 0x212853690fd6e477555fa74ff8f9a4bd55b8cb134af1748c0ccab9baf530e125);
    assert(h[0].y == 0x0b40d25aa1a7f4278c4417cd5b47f9c98246756c42d46a403600008ca2668787);
    assert(h[0] != EmbeddedCurvePoint::generator());
}
