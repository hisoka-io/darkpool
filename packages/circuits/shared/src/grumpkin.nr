//! Grumpkin, the curve barretenberg embeds in BN254: y^2 = x^3 - 17 over BN254 Fr, prime order q = BN254 Fq,
//! cofactor 1. The black boxes encode the identity as (0, 0), which is off the curve, so on-curve is the whole
//! validity check for a public key.
use poseidon::poseidon2::Poseidon2;
use std::embedded_curve_ops::{
    embedded_curve_add, EmbeddedCurvePoint, EmbeddedCurveScalar, fixed_base_scalar_mul,
    multi_scalar_mul,
};

pub fn is_on_curve(p: EmbeddedCurvePoint) -> bool {
    p.y * p.y == p.x * p.x * p.x - 17
}

pub fn assert_valid_point<let N: u32>(p: EmbeddedCurvePoint, msg: str<N>) {
    assert(is_on_curve(p), msg);
}

// s < p < q, so every non-zero Field is a distinct scalar; callers reject zero.
pub fn fixed_base(s: Field) -> EmbeddedCurvePoint {
    fixed_base_scalar_mul(EmbeddedCurveScalar::from_field(s))
}

// p - q. The identity comes out as (0, 0), which is off the curve, so a caller that needs a key checks the result.
pub fn sub(p: EmbeddedCurvePoint, q: EmbeddedCurvePoint) -> EmbeddedCurvePoint {
    embedded_curve_add(p, EmbeddedCurvePoint { x: q.x, y: -q.y })
}

// The caller validates p. (s * -P).x == (s * P).x, so the result does not depend on the sign of p.y.
pub fn ecdh_x(s: Field, p: EmbeddedCurvePoint) -> Field {
    multi_scalar_mul([p], [EmbeddedCurveScalar::from_field(s)]).x
}

// FROST-GRUMPKIN-POSEIDON2-v1 challenge (RFC 9591 H2): the full Poseidon2 output, below p < q.
// Pending outside cryptographer review together with the rest of the ciphersuite.
pub fn challenge(r: EmbeddedCurvePoint, ak: EmbeddedCurvePoint, m: Field) -> Field {
    Poseidon2::hash([crate::tags::SCHNORR_DOMAIN, r.x, r.y, ak.x, ak.y, m], 6)
}

// z*G - e*AK == R as one two-point MSM; negating AK only flips y. A z in [p, q) is re-signed by the signer.
pub fn assert_schnorr(ak: EmbeddedCurvePoint, r: EmbeddedCurvePoint, z: Field, m: Field) {
    assert_valid_point(ak, "authority key not on Grumpkin");
    assert_valid_point(r, "signature R not on Grumpkin");
    let e = challenge(r, ak, m);
    let lhs = multi_scalar_mul(
        [EmbeddedCurvePoint::generator(), EmbeddedCurvePoint { x: ak.x, y: -ak.y }],
        [EmbeddedCurveScalar::from_field(z), EmbeddedCurveScalar::from_field(e)],
    );
    assert((lhs.x == r.x) & (lhs.y == r.y), "spend signature invalid");
}

// Grumpkin generator, barretenberg ecc/curves/grumpkin: (1, sqrt(-16)).
#[test]
fn generator_matches_barretenberg() {
    let g = EmbeddedCurvePoint::generator();
    assert(g.x == 1);
    assert(g.y == 17631683881184975370165255887551781615748388533673675138860);
    assert(is_on_curve(g));
    assert(fixed_base(1) == g);
}

#[test]
fn identity_encoding_is_off_curve() {
    assert(!is_on_curve(EmbeddedCurvePoint { x: 0, y: 0 }));
}

#[test(should_fail_with = "authority key not on Grumpkin")]
fn rejects_off_curve_key() {
    let g = EmbeddedCurvePoint::generator();
    assert_schnorr(EmbeddedCurvePoint { x: g.x, y: g.y + 1 }, g, 1, 0);
}

#[test]
fn ecdh_is_symmetric_and_sign_independent() {
    let a: Field = 0x0abc;
    let b: Field = 0x1def;
    let pa = fixed_base(a);
    let pb = fixed_base(b);
    assert(ecdh_x(a, pb) == ecdh_x(b, pa));
    assert(ecdh_x(a, EmbeddedCurvePoint { x: pb.x, y: -pb.y }) == ecdh_x(a, pb));
}

#[test(should_fail_with = "signature R not on Grumpkin")]
fn rejects_off_curve_r() {
    let g = EmbeddedCurvePoint::generator();
    assert_schnorr(g, EmbeddedCurvePoint { x: g.x, y: g.y + 1 }, 1, 0);
}
