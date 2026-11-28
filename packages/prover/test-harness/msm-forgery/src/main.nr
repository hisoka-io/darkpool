// MULTI_SCALAR_MUL probe (TEST-ONLY; not a production circuit). The tests below pin what the ACVM solver refuses;
// run-gold-standard.sh forges those witnesses past the solver and pins that barretenberg refuses them too.
use std::embedded_curve_ops::{
    embedded_curve_add, EmbeddedCurvePoint, EmbeddedCurveScalar, multi_scalar_mul,
};

global TWO_POW_128: Field = 0x100000000000000000000000000000000;

fn main(lo: Field, hi: Field) -> pub (Field, Field) {
    let p = multi_scalar_mul(
        [EmbeddedCurvePoint::generator()],
        [EmbeddedCurveScalar { lo, hi }],
    );
    (p.x, p.y)
}

#[test]
fn probe_matches_generator_addition() {
    let g = EmbeddedCurvePoint::generator();
    let (x, y) = main(2, 0);
    let twice = embedded_curve_add(g, g);
    assert((x == twice.x) & (y == twice.y));
}

#[test(should_fail_with = "is not less than 2^128")]
fn acvm_rejects_lo_limb_at_2_128() {
    let _ = main(TWO_POW_128 + 5, 0);
}

#[test(should_fail_with = "is not less than 2^128")]
fn acvm_rejects_hi_limb_at_2_128() {
    let _ = main(5, TWO_POW_128);
}

// Grumpkin group order q (= the BN254 base field modulus) plus 5, as canonical 128-bit limbs.
#[test(should_fail_with = "is not a valid grumpkin scalar")]
fn acvm_rejects_scalar_at_or_above_q() {
    let _ = main(
        0x97816a916871ca8d3c208c16d87cfd4c,
        0x30644e72e131a029b85045b68181585d,
    );
}
