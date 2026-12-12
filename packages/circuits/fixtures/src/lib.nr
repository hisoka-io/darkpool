//! Deterministic witness builders for the circuit tests and golden vectors. Byte-identical TS builders pin the
//! same literals; changing any value here moves every KAT.
use shared::grumpkin;
use shared::keys;
use shared::keystore::{self, KS_DEPTH, Leaf};
use shared::note::{Note, NOTE_VERSION, pack_parents};
use shared::{rule, sponge, tags, TREE_DEPTH};
use shared::spend::KeystoreWitness;
use std::embedded_curve_ops::EmbeddedCurvePoint;

pub global COMPLIANCE_SECRET: Field = 0x0c0ffee;
// ask = 1 lets a test sign natively: z = k + e is the exact mod-q value whenever k + e < p (checked in sign).
pub global SPENDER_ASK: Field = 1;
pub global SPENDER_NK: Field = 8;
pub global PAYEE_ASK: Field = 11;
pub global PAYEE_NK: Field = 13;
pub global PAYEE_VIEW: Field = 17;
// Owner tags: each key address's recovery word R (a free word to the circuit), and the account address's W =
// H_OWNER_AUTHORITY([AK_d.x, AK_d.y, R]) over the account's AK_d = spender_ak().
pub global SPENDER_TAG: Field = 0x5e0001;
pub global PAYEE_TAG: Field = 0x5e0002;
pub global ACCOUNT_RECOVERY: Field = 0x5e0005;
pub global ASSET: Field = 0x11234567890123456789012345678901234567890;
// Spend statement context words: now 1,900,000,000 with a root stamped an hour earlier, and the launch hook root.
pub global TIME_WORD: Field = 0x713fa4f000000000713fb300;
pub global HOOK_ROOT: Field = 0;

// A keystore account spender: slot, account secret, one address's nullifier scalar and handle blind. The live spend
// key is spender_ak(), so sign_unit signs for the account too.
pub global ACCOUNT_SLOT: Field = 777;
pub global ACCOUNT_SECRET: Field = 0x0a11ce5ec2e7;
pub global ACCOUNT_NK_D: Field = 42;
pub global ACCOUNT_BLIND: Field = 0x0b11d;

pub fn account_nk_d() -> Field {
    ACCOUNT_NK_D
}

pub fn account_id() -> Field {
    keystore::account_id(ACCOUNT_SLOT, ACCOUNT_SECRET)
}

pub fn account_leaf() -> Leaf {
    Leaf {
        account_id: account_id(),
        version: 1,
        spend_commit: keystore::key_commit(account_id(), spender_ak()),
        recovery_commit: 0,
        pending_commit: 0,
        pending_eta: 0,
    }
}

pub fn account_path() -> [Field; KS_DEPTH] {
    let mut p = [0; KS_DEPTH];
    for i in 0..KS_DEPTH {
        p[i] = (1000 + i) as Field;
    }
    p
}

// The keystore root of the account leaf; key-owned spends in the tests pass the same root, as the pool's current one.
pub fn ks_root() -> Field {
    keystore::sparse_root(account_leaf().hash(), ACCOUNT_SLOT, account_path())
}

pub fn account_tag() -> Field {
    let ak = spender_ak();
    sponge::hash(tags::OWNER_AUTHORITY, [ak.x, ak.y, ACCOUNT_RECOVERY])
}

pub fn account_owner_with(blind: Field) -> Field {
    keys::account_owner(
        keys::handle(account_id(), blind),
        grumpkin::fixed_base(account_nk_d()).x,
        account_tag(),
    )
}

pub fn account_owner() -> Field {
    account_owner_with(ACCOUNT_BLIND)
}

pub fn account_keystore() -> KeystoreWitness {
    KeystoreWitness {
        is_account: true,
        slot: ACCOUNT_SLOT,
        acc_secret: ACCOUNT_SECRET,
        blind: ACCOUNT_BLIND,
        leaf: account_leaf(),
        path: account_path(),
    }
}

// What a key owner passes: every keystore word zero.
pub fn key_keystore() -> KeystoreWitness {
    KeystoreWitness {
        is_account: false,
        slot: 0,
        acc_secret: 0,
        blind: 0,
        leaf: Leaf {
            account_id: 0,
            version: 0,
            spend_commit: 0,
            recovery_commit: 0,
            pending_commit: 0,
            pending_eta: 0,
        },
        path: [0; KS_DEPTH],
    }
}

pub fn compliance_pk() -> EmbeddedCurvePoint {
    grumpkin::fixed_base(COMPLIANCE_SECRET)
}

pub fn spender_ak() -> EmbeddedCurvePoint {
    grumpkin::fixed_base(SPENDER_ASK)
}

pub fn spender_owner() -> Field {
    keys::owner(
        spender_ak(),
        grumpkin::fixed_base(SPENDER_NK).x,
        SPENDER_TAG,
    )
}

pub fn payee_ak() -> EmbeddedCurvePoint {
    grumpkin::fixed_base(PAYEE_ASK)
}

pub fn payee_nk_x() -> Field {
    grumpkin::fixed_base(PAYEE_NK).x
}

pub fn payee_owner() -> Field {
    keys::owner(payee_ak(), payee_nk_x(), PAYEE_TAG)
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

// Grumpkin group order q and BN254 Fr modulus p as little-endian 64-bit limbs.
global Q_LIMBS: [u128; 5] =
    [0x3c208c16d87cfd47, 0x97816a916871ca8d, 0xb85045b68181585d, 0x30644e72e131a029, 0];
global P_LIMBS: [u128; 5] =
    [0x43e1f593f0000001, 0x2833e84879b97091, 0xb85045b68181585d, 0x30644e72e131a029, 0];
global TWO_POW_64_U128: u128 = 0x10000000000000000;

fn limbs(x: Field) -> [u128; 5] {
    let bytes: [u8; 32] = x.to_le_bytes();
    let mut out: [u128; 5] = [0; 5];
    for i in 0..4 {
        let mut pow: u128 = 1;
        for j in 0..8 {
            out[i] += (bytes[i * 8 + j] as u128) * pow;
            pow *= 256;
        }
    }
    out
}

fn at_least(a: [u128; 5], b: [u128; 5]) -> bool {
    let mut decided = false;
    let mut ge = true;
    for k in 0..5 {
        let i = 4 - k;
        if !decided & (a[i] != b[i]) {
            decided = true;
            ge = a[i] > b[i];
        }
    }
    ge
}

fn minus(a: [u128; 5], b: [u128; 5]) -> [u128; 5] {
    let mut out: [u128; 5] = [0; 5];
    let mut borrow: u128 = 0;
    for i in 0..5 {
        let sub = b[i] + borrow;
        if a[i] >= sub {
            out[i] = a[i] - sub;
            borrow = 0;
        } else {
            out[i] = a[i] + TWO_POW_64_U128 - sub;
            borrow = 1;
        }
    }
    out
}

// Signs m under sk * G (sk in 1..=7, so the keystore tests can hold several keys): z = k + sk * e mod q, the mod-q
// reduction done on 64-bit limbs (k + sk * e < 8q, so eight conditional subtractions reach it). Fails if z lands in
// [p, q), which a field-element z cannot carry.
pub fn sign(sk: u8, m: Field, k: Field) -> (EmbeddedCurvePoint, Field) {
    assert((sk >= 1) & (sk <= 7), "fixture signer takes a key in 1..=7");
    let r = grumpkin::fixed_base(k);
    let e = grumpkin::challenge(r, grumpkin::fixed_base(sk as Field), m);
    let el = limbs(e);
    let kl = limbs(k);
    let mut t: [u128; 5] = [0; 5];
    let mut carry: u128 = 0;
    for i in 0..4 {
        let v = kl[i] + (sk as u128) * el[i] + carry;
        t[i] = v % TWO_POW_64_U128;
        carry = v / TWO_POW_64_U128;
    }
    t[4] = carry;
    for _ in 0..8 {
        if at_least(t, Q_LIMBS) {
            t = minus(t, Q_LIMBS);
        }
    }
    assert(!at_least(t, P_LIMBS), "fixture signature lands in [p, q); pick another k");
    let mut z: Field = 0;
    for k2 in 0..4 {
        z = z * 18446744073709551616 + (t[3 - k2] as Field);
    }
    (r, z)
}

// Kage swap witnesses: the taker is the fixture spender holding 100 of ASSET at leaf 0, the maker a key owner (ask 2)
// holding 80 of SWAP_WANT at leaf 1. The taker gives 60 of ASSET (a fee of 2 included) and receives 50; the maker gives
// 53 of SWAP_WANT (a fee of 3 included) and receives 58. Both fees go to the solver, a key address (ask 5). The same
// literals pin the prover's swap vectors.
pub global SWAP_WANT: Field = 0x2bcdefabcdefabcdefabcdefabcdefabcdefabcd;
pub global MAKER_ASK: u8 = 2;
pub global MAKER_NK: Field = 21;
pub global MAKER_TAG: Field = 0x5e0003;
pub global TAKER_INDEX: Field = 0;
pub global MAKER_INDEX: Field = 1;
pub global TAKER_BOUND: Field = 0x0b0a;
pub global MAKER_BOUND: Field = 0x0b0b;
pub global TAKER_NONCE: Field = 0x0d01;
pub global MAKER_NONCE: Field = 0x1234567;
pub global SWAP_EPHS: [Field; 6] = [0x0e01, 0x0e02, 0x0e03, 0x0e04, 0x0e05, 0x0e06];
pub global TAKER_FEE: u128 = 2;
pub global MAKER_FEE: u128 = 3;
pub global SOLVER_ASK: Field = 5;
pub global SOLVER_NK: Field = 0x5e1;
pub global SOLVER_VIEW: Field = 0x71e5;
pub global SOLVER_TAG: Field = 0x5e0004;
global TAKER_PSI: Field = 0x0a11ce;
global MAKER_PSI: Field = 0x0b0b1e;

// One party's spend witness; outputs a and b are (change, received) for the taker and (received, change) for the
// maker, the order each side's signed message names them.
pub struct SwapSide {
    pub note_in: Note,
    pub ak: EmbeddedCurvePoint,
    pub nk: Field,
    pub owner_tag: Field,
    pub ks: KeystoreWitness,
    pub index: Field,
    pub path: [Field; TREE_DEPTH],
    pub r: EmbeddedCurvePoint,
    pub z: Field,
    pub out_a: Note,
    pub eph_a: Field,
    pub blind_a: Field,
    pub out_b: Note,
    pub eph_b: Field,
    pub blind_b: Field,
}

pub fn maker_ak() -> EmbeddedCurvePoint {
    grumpkin::fixed_base(MAKER_ASK as Field)
}

pub fn maker_owner() -> Field {
    keys::owner(maker_ak(), grumpkin::fixed_base(MAKER_NK).x, MAKER_TAG)
}

pub fn swap_taker_note() -> Note {
    note(100, spender_owner(), TAKER_PSI, 0, compliance_pk().x)
}

pub fn swap_maker_note() -> Note {
    let mut n = note(80, maker_owner(), MAKER_PSI, 0, compliance_pk().x);
    n.asset_id = SWAP_WANT;
    n
}

pub fn path_with(sibling: Field) -> [Field; TREE_DEPTH] {
    let mut p = [0; TREE_DEPTH];
    p[0] = sibling;
    p
}

pub fn swap_output(asset: Field, value: u128, owner: Field, index: Field, eph: Field) -> Note {
    let mut n = output_note(value, owner, pack_parents(index, 0), eph);
    n.asset_id = asset;
    n
}

pub fn swap_taker() -> SwapSide {
    let owner = spender_owner();
    SwapSide {
        note_in: swap_taker_note(),
        ak: spender_ak(),
        nk: SPENDER_NK,
        owner_tag: SPENDER_TAG,
        ks: key_keystore(),
        index: TAKER_INDEX,
        path: path_with(swap_maker_note().leaf()),
        r: compliance_pk(),
        z: 0,
        out_a: swap_output(ASSET, 40, owner, TAKER_INDEX, SWAP_EPHS[0]),
        eph_a: SWAP_EPHS[0],
        blind_a: 0,
        out_b: swap_output(SWAP_WANT, 50, owner, TAKER_INDEX, SWAP_EPHS[1]),
        eph_b: SWAP_EPHS[1],
        blind_b: 0,
    }
}

pub fn swap_maker() -> SwapSide {
    let owner = maker_owner();
    SwapSide {
        note_in: swap_maker_note(),
        ak: maker_ak(),
        nk: MAKER_NK,
        owner_tag: MAKER_TAG,
        ks: key_keystore(),
        index: MAKER_INDEX,
        path: path_with(swap_taker_note().leaf()),
        r: compliance_pk(),
        z: 0,
        out_a: swap_output(ASSET, 58, owner, MAKER_INDEX, SWAP_EPHS[2]),
        eph_a: SWAP_EPHS[2],
        blind_a: 0,
        out_b: swap_output(SWAP_WANT, 27, owner, MAKER_INDEX, SWAP_EPHS[3]),
        eph_b: SWAP_EPHS[3],
        blind_b: 0,
    }
}

pub fn solver_ak() -> EmbeddedCurvePoint {
    grumpkin::fixed_base(SOLVER_ASK)
}

pub fn solver_nk_x() -> Field {
    grumpkin::fixed_base(SOLVER_NK).x
}

pub fn solver_view() -> EmbeddedCurvePoint {
    grumpkin::fixed_base(SOLVER_VIEW)
}

pub fn solver_owner() -> Field {
    keys::owner(solver_ak(), solver_nk_x(), SOLVER_TAG)
}

// A solver fee note: a payment to the solver, parents hidden like every payment.
pub fn swap_fee_note(asset: Field, value: u128, eph: Field) -> Note {
    let mut n = output_note(value, solver_owner(), shared::note::PARENTS_HIDDEN, eph);
    n.asset_id = asset;
    n
}

pub fn swap_nullifier(s: SwapSide) -> Field {
    keys::nullifier(s.nk, compliance_pk(), s.note_in.psi, s.index)
}

// Signs a side's message with AK = G (the fixture spender, or a keystore account whose live key is G).
pub fn swap_sign_unit(s: SwapSide, m: Field, k: Field) -> SwapSide {
    let mut out = s;
    let (r, z) = sign_unit(m, k);
    out.r = r;
    out.z = z;
    out
}

pub fn swap_sign_maker(s: SwapSide, m: Field) -> SwapSide {
    let mut out = s;
    let (r, z) = sign(MAKER_ASK, m, MAKER_NONCE);
    out.r = r;
    out.z = z;
    out
}

#[test]
fn small_key_signatures_verify() {
    for sk in 1..6 {
        let (r, z) = sign(sk as u8, 0x1234, 0x1234567);
        grumpkin::assert_schnorr(grumpkin::fixed_base(sk as Field), r, z, 0x1234);
    }
}

#[test(should_fail_with = "spend signature invalid")]
fn small_key_signature_rejects_another_key() {
    let (r, z) = sign(3, 0x1234, 0x1234567);
    grumpkin::assert_schnorr(grumpkin::fixed_base(2), r, z, 0x1234);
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
