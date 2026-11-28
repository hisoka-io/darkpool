// Point-addition and scalar-slice forgery harness (test-only; not a production circuit).
//
// Every scalar multiplication in the circuits runs the vendored twisted-Edwards addition
// (`add_internal`, packages/circuits/vendor/noir-edwards/src/lib.nr), whose output (x, y) and the product
// `lambda = x1*x2*y1*y2` come from an unconstrained hint. Three asserts bind the hint:
//   x * (1 + d*lambda) == x1*y2 + y1*x2,  y * (1 - d*lambda) == y1*y2 - a*x1*x2,  lambda == x1*x2*y1*y2.
// nargo tests on the circuits build the hint honestly, so they can never tell whether a binding is missing.
// `add_binding` copies the constrained body with the hint lifted to arguments, so a test can feed a forged
// one; `check-byte-identity.sh` keeps the copy identical to the vendored source.
//
// The differential: with the lambda assert removed, a prover picks lambda to steer x to ANY target and the
// two remaining asserts still pass. Each scalar multiplication result would then be prover-chosen, which is
// the under-constrained variable-base scalar multiplication class (an output not bound to its base point).
//
// The second pair covers `ScalarField<N>::from` for N < 64 (vendor/noir-edwards/src/scalar_field.nr): that
// path range-checks no slice to 4 bits. A decomposition with an out-of-table slice satisfies its binding
// `acc - skew == x`; what rejects it is the 16-entry Straus table read in `mul`. Any future use of those slices
// other than as an index into a 16-entry table loses that bound.

use edwards::{bjj::BabyJubJub, CurveTrait};

global A: Field = 168700;
global D: Field = 168696;

global BASE8_X: Field = 0x0bb77a6ad63e739b4eacb2e09d6277c12ab8d8010534e0b62893f3f6bb957051;
global BASE8_Y: Field = 0x25797203f7a0b24925572e1cd16bf9edfce0051fb9e133774b3c257a872d7d8b;

fn add_binding(
    x1: Field,
    y1: Field,
    x2: Field,
    y2: Field,
    x: Field,
    y: Field,
    lambda: Field,
    a: Field,
    d: Field,
) -> (Field, Field) {
    let x1x2 = x1 * x2;
    let x1y2 = x1 * y2;
    std::as_witness(x1x2);
    std::as_witness(x1y2);
    let x_lhs = x * lambda * d + x - x1y2; // equals y1x2
    let y_lhs = y * lambda * -d + y + x1x2 * a; // equals y1y2
    let y1x2 = y1 * x2;
    let y1y2 = y1 * y2;
    std::as_witness(y1x2);
    std::as_witness(y1y2);
    let y1y2x1x2 = y1y2 * x1x2;
    assert(x_lhs == y1x2);
    assert(y_lhs == y1y2);
    assert(y1y2x1x2 == lambda);
    (x, y)
}

fn add_binding_ablated(
    x1: Field,
    y1: Field,
    x2: Field,
    y2: Field,
    x: Field,
    y: Field,
    lambda: Field,
    a: Field,
    d: Field,
) -> (Field, Field) {
    let x1x2 = x1 * x2;
    let x1y2 = x1 * y2;
    std::as_witness(x1x2);
    std::as_witness(x1y2);
    let x_lhs = x * lambda * d + x - x1y2; // equals y1x2
    let y_lhs = y * lambda * -d + y + x1x2 * a; // equals y1y2
    let y1x2 = y1 * x2;
    let y1y2 = y1 * y2;
    std::as_witness(y1x2);
    std::as_witness(y1y2);
    let y1y2x1x2 = y1y2 * x1x2;
    assert(x_lhs == y1x2);
    assert(y_lhs == y1y2);
    assert(y1y2x1x2 == y1y2x1x2);
    (x, y)
}

unconstrained fn honest_add_hint(
    x1: Field,
    y1: Field,
    x2: Field,
    y2: Field,
) -> (Field, Field, Field) {
    let lambda = y1 * y2 * x1 * x2;
    let y = (x1 * x2 * A - y1 * y2) / (lambda * D - 1);
    let x = (x1 * y2 + y1 * x2) / (lambda * D + 1);
    (x, y, lambda)
}

// Solves the two output equations for lambda and y once x is fixed to `target_x`.
unconstrained fn forged_add_hint(
    x1: Field,
    y1: Field,
    x2: Field,
    y2: Field,
    target_x: Field,
) -> (Field, Field, Field) {
    let lambda = ((x1 * y2 + y1 * x2) / target_x - 1) / D;
    let y = (y1 * y2 - A * x1 * x2) / (1 - D * lambda);
    (target_x, y, lambda)
}

fn width_binding<let N: u32>(slices: [u8; N], skew: bool, x: Field) {
    let mut acc: Field = (slices[0] as Field) * 2 - 15;
    for i in 1..N {
        acc *= 16;
        acc += (slices[i] as Field) * 2 - 15;
    }
    assert(acc - skew as Field == x);
}

unconstrained fn to_le_radix_16<let N: u32>(value: Field) -> [u8; N] {
    let bytes = value.to_le_bytes::<(N + 1) / 2>();
    let mut result: [u8; N] = [0; N];
    for index in 0..(N / 2) {
        result[index * 2] = bytes[index] & 0x0F;
        result[index * 2 + 1] = (bytes[index] >> 4);
    }
    if (N & 1) == 1 {
        result[N - 1] = bytes[bytes.len() - 1];
    }
    result
}

// The vendored `get_wnaf_slices`: honest odd-digit slices plus the even-scalar skew.
unconstrained fn honest_wnaf_slices<let N: u32>(x: Field) -> ([u8; N], bool) {
    let mut result: [u8; N] = [0; N];
    let mut nibbles: [u8; N] = to_le_radix_16(x);
    let skew: bool = nibbles[0] & 1 == 0;
    nibbles[0] += skew as u8;
    result[N - 1] = (nibbles[0] + 15) / 2;
    for i in 1..N {
        let nibble: u8 = nibbles[i];
        result[N - 1 - i] = (nibble + 15) / 2;
        if (nibble & 1 == 0) {
            result[N - 1 - i] += 1;
            result[N - i] -= 8;
        }
    }
    (result, skew)
}

// Moves 16 out of digit i into digit i + 1 as 256: the integer is unchanged and slice i + 1 leaves the table.
unconstrained fn out_of_table_slices<let N: u32>(x: Field) -> ([u8; N], bool, u32) {
    let (mut slices, skew) = honest_wnaf_slices::<N>(x);
    let mut moved = N;
    for i in 0..N - 1 {
        if (moved == N) & (slices[i] >= 8) {
            slices[i] -= 8;
            slices[i + 1] += 128;
            moved = i + 1;
        }
    }
    (slices, skew, moved)
}

fn base8() -> BabyJubJub {
    BabyJubJub::new(BASE8_X, BASE8_Y)
}

fn add_inputs() -> (BabyJubJub, BabyJubJub, BabyJubJub) {
    let p = base8();
    let q = p.dbl();
    let target = q.dbl() + p;
    (p, q, target)
}

fn straus_table_read(index: u32) -> Field {
    let mut table: [Field; 16] = [0; 16];
    let mut point = base8();
    for i in 0..16 {
        table[i] = point.x;
        point = point + base8();
    }
    table[index]
}

global SCALAR: Field = 0x1c8;

#[test]
fn mirror_matches_the_vendored_addition_on_an_honest_hint() {
    let (p, q, _) = add_inputs();
    // Safety: honest hint; add_binding checks it.
    let (x, y, lambda) = unsafe { honest_add_hint(p.x, p.y, q.x, q.y) };
    let (sx, sy) = add_binding(p.x, p.y, q.x, q.y, x, y, lambda, A, D);
    let sum = p + q;
    assert_eq(sx, sum.x);
    assert_eq(sy, sum.y);
}

#[test]
fn the_forged_hint_reaches_an_attacker_chosen_x() {
    let (p, q, target) = add_inputs();
    // Safety: forged hint; this test only checks what the forgery would output.
    let (x, _, _) = unsafe { forged_add_hint(p.x, p.y, q.x, q.y, target.x) };
    assert_eq(x, target.x);
    assert(x != (p + q).x, "the target must differ from the true sum, else the forgery is vacuous");
}

#[test(should_fail)]
fn forgery_rejected_by_the_lambda_binding() {
    let (p, q, target) = add_inputs();
    // Safety: forged hint, expected to be rejected.
    let (x, y, lambda) = unsafe { forged_add_hint(p.x, p.y, q.x, q.y, target.x) };
    let _ = add_binding(p.x, p.y, q.x, q.y, x, y, lambda, A, D);
}

#[test]
fn forged_hint_passes_every_assert_except_the_lambda_binding() {
    let (p, q, target) = add_inputs();
    // Safety: forged hint; the ablated rig is expected to accept it.
    let (x, y, lambda) = unsafe { forged_add_hint(p.x, p.y, q.x, q.y, target.x) };
    let (fx, _) = add_binding_ablated(p.x, p.y, q.x, q.y, x, y, lambda, A, D);
    assert_eq(fx, target.x);
}

#[test(should_fail)]
fn forged_x_under_the_honest_lambda_rejected() {
    let (p, q, _) = add_inputs();
    // Safety: honest hint with x shifted, expected to be rejected.
    let (x, y, lambda) = unsafe { honest_add_hint(p.x, p.y, q.x, q.y) };
    let _ = add_binding(p.x, p.y, q.x, q.y, x + 1, y, lambda, A, D);
}

#[test(should_fail)]
fn forged_y_under_the_honest_lambda_rejected() {
    let (p, q, _) = add_inputs();
    // Safety: honest hint with y shifted, expected to be rejected.
    let (x, y, lambda) = unsafe { honest_add_hint(p.x, p.y, q.x, q.y) };
    let _ = add_binding(p.x, p.y, q.x, q.y, x, y + 1, lambda, A, D);
}

#[test]
fn ablated_rig_still_accepts_an_honest_addition() {
    let (p, q, _) = add_inputs();
    // Safety: honest hint.
    let (x, y, lambda) = unsafe { honest_add_hint(p.x, p.y, q.x, q.y) };
    let (sx, _) = add_binding_ablated(p.x, p.y, q.x, q.y, x, y, lambda, A, D);
    assert_eq(sx, (p + q).x);
}

#[test(should_fail)]
fn ablated_rig_still_rejects_a_forged_x_under_the_honest_lambda() {
    let (p, q, _) = add_inputs();
    // Safety: honest hint with x shifted, expected to be rejected.
    let (x, y, lambda) = unsafe { honest_add_hint(p.x, p.y, q.x, q.y) };
    let _ = add_binding_ablated(p.x, p.y, q.x, q.y, x + 1, y, lambda, A, D);
}

#[test]
fn an_out_of_table_decomposition_satisfies_the_width_63_binding() {
    // Safety: forged decomposition; the binding is expected to accept it.
    let (slices, skew, moved) = unsafe { out_of_table_slices::<63>(SCALAR) };
    assert(moved < 63, "no slice of the honest decomposition was >= 8; pick another scalar");
    assert(slices[moved] >= 16, "the moved slice must leave the 16-entry table");
    width_binding::<63>(slices, skew, SCALAR);
}

#[test(should_fail)]
fn the_straus_table_read_rejects_an_out_of_table_slice() {
    // Safety: forged decomposition; only its out-of-table slice is used.
    let (slices, _, moved) = unsafe { out_of_table_slices::<63>(SCALAR) };
    let _ = straus_table_read(slices[moved] as u32);
}

#[test]
fn the_straus_table_read_accepts_every_in_table_slice() {
    // Safety: honest decomposition.
    let (slices, skew) = unsafe { honest_wnaf_slices::<63>(SCALAR) };
    width_binding::<63>(slices, skew, SCALAR);
    for i in 0..63 {
        let _ = straus_table_read(slices[i] as u32);
    }
}

fn main(x1: pub Field, y1: pub Field) -> pub Field {
    let p = BabyJubJub::new(x1, y1);
    let q = p.dbl();
    let target = q.dbl() + p;
    // Safety: MALICIOUS hint, the attacker-chosen output.
    let (x, y, lambda) = unsafe { forged_add_hint(p.x, p.y, q.x, q.y, target.x) };
    let (fx, _) = add_binding_ablated(p.x, p.y, q.x, q.y, x, y, lambda, A, D);
    assert(fx != (p + q).x, "the forged sum must differ from the true sum");
    assert(fx == target.x, "the forged sum must reach the attacker's target");
    fx
}
