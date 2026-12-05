// MULTI_SCALAR_MUL probe (TEST-ONLY; not a production circuit) in the shape of the spend signature check: a
// two-term MSM over the generator and a variable base, z*G + e*P. The tests below pin what the ACVM solver refuses;
// run-gold-standard.sh forges those witnesses past the solver and pins that barretenberg refuses them too. The
// forgeries target the generator term's scalar and the output; the variable base and its scalar stay honest.
use std::embedded_curve_ops::{
    embedded_curve_add, EmbeddedCurvePoint, EmbeddedCurveScalar, multi_scalar_mul,
};

global TWO_POW_128: Field = 0x100000000000000000000000000000000;

fn main(
    lo: Field,
    hi: Field,
    e_lo: Field,
    e_hi: Field,
    base: EmbeddedCurvePoint,
) -> pub (Field, Field) {
    let p = multi_scalar_mul(
        [EmbeddedCurvePoint::generator(), base],
        [EmbeddedCurveScalar { lo, hi }, EmbeddedCurveScalar { lo: e_lo, hi: e_hi }],
    );
    (p.x, p.y)
}

fn base() -> EmbeddedCurvePoint {
    let g = EmbeddedCurvePoint::generator();
    embedded_curve_add(g, embedded_curve_add(g, g))
}

#[test]
fn probe_matches_generator_addition() {
    let g = EmbeddedCurvePoint::generator();
    let (x, y) = main(2, 0, 1, 0, base());
    let expected = embedded_curve_add(embedded_curve_add(g, g), base());
    assert((x == expected.x) & (y == expected.y));
}

#[test(should_fail_with = "is not less than 2^128")]
fn acvm_rejects_lo_limb_at_2_128() {
    let _ = main(TWO_POW_128 + 5, 0, 1, 0, base());
}

#[test(should_fail_with = "is not less than 2^128")]
fn acvm_rejects_hi_limb_at_2_128() {
    let _ = main(5, TWO_POW_128, 1, 0, base());
}

// Grumpkin group order q (= the BN254 base field modulus) plus 5, as canonical 128-bit limbs.
#[test(should_fail_with = "is not a valid grumpkin scalar")]
fn acvm_rejects_scalar_at_or_above_q() {
    let _ = main(
        0x97816a916871ca8d3c208c16d87cfd4c,
        0x30644e72e131a029b85045b68181585d,
        1,
        0,
        base(),
    );
}
