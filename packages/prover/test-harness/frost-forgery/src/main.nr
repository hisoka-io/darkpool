// FROST forgery (TEST-ONLY; not a production circuit). A group spend is one Grumpkin Schnorr check,
// z*G - e*AK == R, where e = H(R, AK, m) is recomputed in circuit. A forger with no share picks any z and e, sets
// R = z*G - e*AK and the group equation holds by construction; only recomputing e from R binds the signature to the
// message and the key. `main` is the production check with e taken as a free witness (check-ablation.sh pins the
// difference); the tests show the production check refuses the forged pair and accepts a TS 2-of-3 group signature.
use shared::grumpkin::assert_valid_point;
use std::embedded_curve_ops::{EmbeddedCurvePoint, EmbeddedCurveScalar, multi_scalar_mul};

mod tests;

// The production signature check (shared grumpkin.nr assert_schnorr) with the challenge supplied, not recomputed.
pub fn assert_schnorr_with_free_challenge(
    ak: EmbeddedCurvePoint,
    r: EmbeddedCurvePoint,
    z: Field,
    m: Field,
    e: Field,
) {
    assert_valid_point(ak, "authority key not on Grumpkin");
    assert_valid_point(r, "signature R not on Grumpkin");
    let _ = m;
    let lhs = multi_scalar_mul(
        [EmbeddedCurvePoint::generator(), EmbeddedCurvePoint { x: ak.x, y: -ak.y }],
        [EmbeddedCurveScalar::from_field(z), EmbeddedCurveScalar::from_field(e)],
    );
    assert((lhs.x == r.x) & (lhs.y == r.y), "spend signature invalid");
}

// The ablated group spend authorisation over message m.
fn main(
    group_key: pub EmbeddedCurvePoint,
    m: pub Field,
    r: EmbeddedCurvePoint,
    z: Field,
    e: Field,
) {
    assert_schnorr_with_free_challenge(group_key, r, z, m, e);
}
