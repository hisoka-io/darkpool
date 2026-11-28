// Screener attestations verified inside the deposit proof: Schnorr over Grumpkin, BN254's embedded curve
// (y^2 = x^3 - 17 over BN254 Fr, prime order q = BN254 Fq, cofactor 1), checked with the prime-order verification
// equation of RFC 9591 (FROST); the Poseidon2 ciphersuite has had no outside review. The black-box MSM encodes
// infinity as (0, 0), which is off the curve, so an on-curve check also rules out the identity. TS twin:
// packages/wallets/src/experimental/screening/attestation.ts.
use poseidon::poseidon2::Poseidon2;
use std::embedded_curve_ops::{EmbeddedCurvePoint, EmbeddedCurveScalar, multi_scalar_mul};

// keccak256("hisoka.screen.attest.v1") % BN254_Fr
pub global ATTEST_DOMAIN: Field =
    0x0d2c8385c499fddf92cb972b36c39640b2f1858637bfda394cbf72b1a7778c8c;
// keccak256("hisoka.screen.schnorr.v1") % BN254_Fr
pub global SCREEN_SCHNORR_DOMAIN: Field =
    0x221630e427a87938c0e52a66ebdc65955d2b9b58005b5ec31aa5a838515c4766;
// keccak256("hisoka.screen.set.v1") % BN254_Fr
pub global SCREENER_SET_DOMAIN: Field =
    0x2eff79ed40a77d25014f836dbe7c92eaa3bbea9c8d9273d1c9446a4cb4e7e000;
// keccak256("hisoka.screen.rule.v1") % BN254_Fr
pub global RULE_DOMAIN: Field = 0x0055fdb5ede6522531a861d78a4b605ea51033ee9a3988f022a13efb8b75e54f;
// keccak256("hisoka.screen.rule.blinder.v1") % BN254_Fr
pub global RULE_BLINDER_DOMAIN: Field =
    0x16b8792d3a37340b4c5ed5ca6f8d73182f78c4010c5aec7d614de641e6cacff5;

pub global TIER_LOW: u8 = 0;
pub global TIER_MEDIUM: u8 = 1;
pub global TIER_HIGH: u8 = 2;
pub global EPOCH_SECONDS: u64 = 3600;
// Windows in epochs; 72 h is the ceiling so no private exit ever waits longer.
pub global WINDOW_MEDIUM: u64 = 24;
pub global WINDOW_HIGH: u64 = 72;

pub struct GPoint {
    pub x: Field,
    pub y: Field,
}

pub struct Attestation {
    pub present: bool,
    pub tier: u8,
    pub expiry: u64,
    pub r: GPoint,
    pub z: Field,
}

// origin and deposit_nonce are computed by the pool contract from the payer; the nonce makes each attestation
// single use.
pub struct DepositFacts {
    pub origin: Field,
    pub deposit_nonce: Field,
    pub asset_id: Field,
    pub value: Field,
    pub deposit_binding: Field,
}

pub fn assert_on_grumpkin(p: GPoint) {
    assert(p.y * p.y == p.x * p.x * p.x - 17, "point not on Grumpkin");
}

pub fn attestation_message(f: DepositFacts, tier: u8, expiry: u64) -> Field {
    Poseidon2::hash(
        [
            ATTEST_DOMAIN,
            f.origin,
            f.deposit_nonce,
            f.asset_id,
            f.value,
            tier as Field,
            expiry as Field,
            f.deposit_binding,
        ],
        8,
    )
}

// z*G - e*Y == R in one 2-point MSM (-Y = (x, -y) is free). z is read as a canonical Field (from_field is a
// constrained split), so the signer re-signs in the 2^-127 case z >= BN254_Fr. e < BN254_Fr < q needs no reduction.
pub fn schnorr_holds(y: GPoint, r: GPoint, z: Field, m: Field) -> bool {
    let e = Poseidon2::hash([SCREEN_SCHNORR_DOMAIN, r.x, r.y, y.x, y.y, m], 6);
    let lhs = multi_scalar_mul(
        [EmbeddedCurvePoint::generator(), EmbeddedCurvePoint { x: y.x, y: -y.y }],
        [EmbeddedCurveScalar::from_field(z), EmbeddedCurveScalar::from_field(e)],
    );
    (z != 0) & (lhs.x == r.x) & (lhs.y == r.y)
}

pub fn screener_set_hash<let N: u32>(keys: [GPoint; N]) -> Field {
    let mut words: [Field; 2 * N + 1] = [0; 2 * N + 1];
    words[0] = SCREENER_SET_DOMAIN;
    for i in 0..N {
        words[1 + 2 * i] = keys[i].x;
        words[2 + 2 * i] = keys[i].y;
    }
    Poseidon2::hash(words, 2 * N + 1)
}

// Strictest tier over the whole set: a missing attestation counts as HIGH, so withholding one buys nothing and
// no depositor is ever refused for lacking one.
pub fn screened_tier<let N: u32>(
    screener_set: Field,
    keys: [GPoint; N],
    atts: [Attestation; N],
    facts: DepositFacts,
    now: u64,
) -> u8 {
    assert(screener_set_hash(keys) == screener_set, "screener keys do not match the pool's set");
    let mut tier = TIER_LOW;
    for i in 0..N {
        assert_on_grumpkin(keys[i]);
        let a = atts[i];
        let t = if a.present {
            assert(a.tier <= TIER_HIGH, "attested tier out of range");
            assert(now <= a.expiry, "attestation expired");
            assert_on_grumpkin(a.r);
            let m = attestation_message(facts, a.tier, a.expiry);
            assert(schnorr_holds(keys[i], a.r, a.z, m), "screener signature invalid");
            a.tier
        } else {
            TIER_HIGH
        };
        if t > tier {
            tier = t;
        }
    }
    tier
}

pub fn ripe_epoch(now: u64, tier: u8) -> u64 {
    let window = if tier == TIER_LOW {
        0
    } else if tier == TIER_MEDIUM {
        WINDOW_MEDIUM
    } else {
        WINDOW_HIGH
    };
    now / EPOCH_SECONDS + window
}

// The blinder comes from psi, so the wallet seed recovers it and the prover cannot choose it.
pub fn rule_blinder(psi: Field) -> Field {
    Poseidon2::hash([RULE_BLINDER_DOMAIN, psi], 2)
}

pub fn rule_commit(ripe: u64, origin: Field, blinder: Field) -> Field {
    Poseidon2::hash([RULE_DOMAIN, ripe as Field, origin, blinder], 4)
}

pub mod kat {
    use super::{Attestation, DepositFacts, GPoint};

    pub global SCREENER_SET: Field =
        0x152cc7d2a87aca205f267e0ea586a6db40d26f0ce778f3f3e510db5d391066c9;
    pub global NOW: u64 = 1799990000;
    pub global EXPIRY: u64 = 1800000000;

    pub fn keys() -> [GPoint; 3] {
        [
            GPoint {
                x: 0x2c1c0663d809541cfe010a4ae518a17ee6e31c20e8298d3a9519dc32bb21dd3e,
                y: 0x1f761cc45f2ec6626e1b30a6ef020ce0cfe74a4ce93312f970e6cac93f06b94e,
            },
            GPoint {
                x: 0x268b6615949a09e861d752c5d4eb484adeefab7e23978f964e2bb7e974a71f55,
                y: 0x25ffe7f8c7e9864e0a7ebdca01d41e95918d198d23ce1ba77631674fa449e482,
            },
            GPoint {
                x: 0x0d23916d26da08cac05b97a39bf5ea498932645854f718789b6a92f1112cd899,
                y: 0x2875b5f180aabf1c14c34ce7a7c6fd3a4014afed96b505269c774b2d21e29245,
            },
        ]
    }

    // Binds the deposit KAT: fixture note, eph = 5.
    pub fn facts() -> DepositFacts {
        DepositFacts {
            origin: 0xc0ffee,
            deposit_nonce: 7,
            asset_id: 0x1234567890123456789012345678901234567890,
            value: 100,
            deposit_binding: 0x1961ff2315812fd2f3e459a258f5ded2dde68cd35c79c8b9fb443e1860e1fbe4,
        }
    }

    // Screeners sign LOW, MEDIUM, LOW (keys 0x1111, 0x2222, 0x3333; nonces 0xabc0..0xabc2).
    pub fn atts() -> [Attestation; 3] {
        [
            Attestation {
                present: true,
                tier: 0,
                expiry: EXPIRY,
                r: GPoint {
                    x: 0x0f7b3206ba7cd251b7c04b877279c60ba3a179035aa9b094de69d3c361d248cd,
                    y: 0x1f9f11c303d6306a61033df60f379ec2e4855c9ca595f00ae402fb8063a55f94,
                },
                z: 0x2558a09f41cd28b43de25a778b8f08d88d03a7b2b9457a50bf9a879e776904cb,
            },
            Attestation {
                present: true,
                tier: 1,
                expiry: EXPIRY,
                r: GPoint {
                    x: 0x2deacc165133ed48e67ff383c6056a26e3119d6faffd6d73013fa192113d138c,
                    y: 0x270dfa0dd3f80cb6f54c4d7bf8f6611e2f6fb3e0bf6cd844d2c689166c6171f8,
                },
                z: 0x2e77cbcaa48aa7aa7fec3af79ec60a0863830d5338c106eef4d237bb17054a2e,
            },
            Attestation {
                present: true,
                tier: 0,
                expiry: EXPIRY,
                r: GPoint {
                    x: 0x16a4a30fdec4ac2f53545f87f6089f70fc72bb977553670d44a6b7d4a5281a4c,
                    y: 0x039bf2fb1da78627431372539d6dba5476f22eb78ffafe2fcffc6c2bcda6ce7f,
                },
                z: 0x18bc8813fc7727cc7df0e455aaaa6cceaa8faf36c3a2efbd80b4d6f77d987c78,
            },
        ]
    }
}

#[test]
fn kat_generator_and_scalar_mul_match_ts() {
    let g = EmbeddedCurvePoint::generator();
    assert(g.x == 1);
    assert(g.y == 0x0000000000000002cf135e7506a45d632d270d45f1181294833fc48d823f272c);
    let five = std::embedded_curve_ops::fixed_base_scalar_mul(EmbeddedCurveScalar::from_field(5));
    assert(five.x == 0x1b0986d603033be6321c1804f6f8b4b14aef014e65a64d9544a6430582694387);
    assert(five.y == 0x1abea81d71f73426f65a8c459264a01ac86750c6d8f6f4eae608fe0c8e2d982d);
}

#[test]
fn kat_set_hash_and_messages_match_ts() {
    assert(screener_set_hash(kat::keys()) == kat::SCREENER_SET);
    let f = kat::facts();
    assert(
        attestation_message(f, 0, kat::EXPIRY)
            == 0x0a3db982f4fd9c3fab75b96526c0b8c6e85d7df67e8c25b74ef36a77d222f753,
    );
    assert(
        attestation_message(f, 1, kat::EXPIRY)
            == 0x161c9e9284d885ac4fb6d59fce2360759ffb0067081fab531c23f0a29562600f,
    );
}

#[test]
fn kat_strictest_tier_wins() {
    let tier = screened_tier(
        kat::SCREENER_SET,
        kat::keys(),
        kat::atts(),
        kat::facts(),
        kat::NOW,
    );
    assert(tier == TIER_MEDIUM);
    assert(ripe_epoch(kat::NOW, tier) == 0x7a135);
}

// Fixture note psi; the rule binds the ripe epoch and the origin a later flag would match.
#[test]
fn kat_rule_blinder_and_commitment_match_ts() {
    let blinder = rule_blinder(
        0x0981a88f9e119b057498a4ab99ed5379a1ea91c642454fc0c07aacc1f5cd5731,
    );
    assert(blinder == 0x10093f94d8421b455a2f4a230024cb0aa07b6edfc2c551741ee7ffa0f52f9aa2);
    assert(
        rule_commit(0x7a135, 0xc0ffee, blinder)
            == 0x0c39a7bbe1286e29a633bdb2a834a5badd459a3a42954012a58de5d003531031,
    );
}

#[test]
fn absent_attestation_counts_high_never_refuses() {
    let mut atts = kat::atts();
    atts[1].present = false;
    let tier = screened_tier(kat::SCREENER_SET, kat::keys(), atts, kat::facts(), kat::NOW);
    assert(tier == TIER_HIGH);
}

#[test(should_fail_with = "screener signature invalid")]
fn reject_tier_lowered_after_signing() {
    let mut atts = kat::atts();
    atts[1].tier = TIER_LOW;
    let _ = screened_tier(kat::SCREENER_SET, kat::keys(), atts, kat::facts(), kat::NOW);
}

#[test(should_fail_with = "screener signature invalid")]
fn reject_attestation_for_another_deposit() {
    let mut f = kat::facts();
    f.deposit_binding += 1;
    let _ = screened_tier(kat::SCREENER_SET, kat::keys(), kat::atts(), f, kat::NOW);
}

#[test(should_fail_with = "screener signature invalid")]
fn reject_attestation_on_the_next_deposit_nonce() {
    let mut f = kat::facts();
    f.deposit_nonce += 1;
    let _ = screened_tier(kat::SCREENER_SET, kat::keys(), kat::atts(), f, kat::NOW);
}

#[test(should_fail_with = "screener signature invalid")]
fn reject_attestation_for_another_origin() {
    let mut f = kat::facts();
    f.origin += 1;
    let _ = screened_tier(kat::SCREENER_SET, kat::keys(), kat::atts(), f, kat::NOW);
}

#[test(should_fail_with = "point not on Grumpkin")]
fn reject_off_curve_screener_key_under_its_own_set_hash() {
    let mut keys = kat::keys();
    keys[0].x += 1;
    let _ = screened_tier(
        screener_set_hash(keys),
        keys,
        kat::atts(),
        kat::facts(),
        kat::NOW,
    );
}

// A valid signature by key 0x1111 (nonce 0xabc3) over tier 3, so only the range check rejects it.
#[test(should_fail_with = "attested tier out of range")]
fn reject_signed_tier_out_of_range() {
    let mut atts = kat::atts();
    atts[0].tier = 3;
    atts[0].r = GPoint {
        x: 0x185679f1d22011ed1faf97f490250f59729b1755b0f0df916e1e6b5aacb20433,
        y: 0x0c66cd2734b5052d700e36ebc26ad2a62e8f8908c0e10133659449b20d239e19,
    };
    atts[0].z = 0x216f4da4815e2e496d9f020a6ff78bd9b9684aad982c591e3fdae1d08bbe5011;
    let _ = screened_tier(kat::SCREENER_SET, kat::keys(), atts, kat::facts(), kat::NOW);
}

#[test(should_fail_with = "screener signature invalid")]
fn reject_attestation_for_another_amount() {
    let mut f = kat::facts();
    f.value = 101;
    let _ = screened_tier(kat::SCREENER_SET, kat::keys(), kat::atts(), f, kat::NOW);
}

#[test(should_fail_with = "screener signature invalid")]
fn reject_mutated_z() {
    let mut atts = kat::atts();
    atts[0].z += 1;
    let _ = screened_tier(kat::SCREENER_SET, kat::keys(), atts, kat::facts(), kat::NOW);
}

#[test(should_fail_with = "screener signature invalid")]
fn reject_negated_r() {
    let mut atts = kat::atts();
    atts[0].r.y = -atts[0].r.y;
    let _ = screened_tier(kat::SCREENER_SET, kat::keys(), atts, kat::facts(), kat::NOW);
}

#[test(should_fail_with = "screener signature invalid")]
fn reject_swapped_signatures() {
    let mut atts = kat::atts();
    let a0 = atts[0];
    atts[0] = atts[2];
    atts[2] = a0;
    let _ = screened_tier(kat::SCREENER_SET, kat::keys(), atts, kat::facts(), kat::NOW);
}

#[test(should_fail_with = "attestation expired")]
fn reject_expired_attestation() {
    let _ = screened_tier(
        kat::SCREENER_SET,
        kat::keys(),
        kat::atts(),
        kat::facts(),
        kat::EXPIRY + 1,
    );
}

#[test(should_fail_with = "screener keys do not match the pool's set")]
fn reject_substituted_screener_key() {
    let mut keys = kat::keys();
    keys[0] = keys[2];
    let _ = screened_tier(kat::SCREENER_SET, keys, kat::atts(), kat::facts(), kat::NOW);
}

#[test(should_fail_with = "point not on Grumpkin")]
fn reject_off_curve_r() {
    let mut atts = kat::atts();
    atts[0].r.x += 1;
    let _ = screened_tier(kat::SCREENER_SET, kat::keys(), atts, kat::facts(), kat::NOW);
}

// R* = -R signed against its own challenge (key 0x1111, nonce 0x7777, tier LOW): z*G - e*Y lands on R, the x-twin of
// R*, so only the y comparison rejects it.
#[test(should_fail_with = "screener signature invalid")]
fn reject_twin_r_with_matching_x() {
    let mut atts = kat::atts();
    atts[0].r = GPoint {
        x: 0x0f97cffbe72fe08ee4ba397b6031ba3ec052475d8cbaae31f23792f1ad7d7260,
        y: 0x300d4cfec1b3e4dec6d906c6f6332f547098e0297a0d33af01a31f9b31b378c7,
    };
    atts[0].z = 0x25b509fccdf0f246d0059450548baead17507eb70d4bf5b64662f3c6b83241b5;
    let _ = screened_tier(kat::SCREENER_SET, kat::keys(), atts, kat::facts(), kat::NOW);
}
