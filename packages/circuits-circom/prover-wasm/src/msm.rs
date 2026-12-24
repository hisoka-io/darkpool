//! Multi-scalar multiplication (Pippenger's bucket method with signed digits) on the shared rayon pool.
//!
//! ark-ec 0.6.0 starts a private thread pool inside every multiplication (scalar_mul/variable_base/mod.rs,
//! `msm_bigint_wnaf`), which panics in a browser: only `initThreadPool` can start threads there. This one works one
//! window per task on the pool it is called from. Its running time depends on the scalars, as arkworks' does.

use ark_bls12_381::Fr;
use ark_ec::VariableBaseMSM;
use ark_ff::{BigInt, BigInteger, PrimeField};
use rayon::prelude::*;
use zeroize::Zeroizing;

const SCALAR_BITS: usize = Fr::MODULUS_BIT_SIZE as usize;
const MAX_WINDOW: usize = 15;
/// Scalars this short touch only the lowest windows, so they do not count when the window size is chosen.
const SHORT_BITS: u32 = 64;

fn windows(c: usize) -> usize {
    SCALAR_BITS / c + 1
}

/// The window size with the least work: one mixed addition per point (10 products) and two full additions per bucket
/// (14 each) in every window.
fn window_size(points: usize) -> usize {
    (2..=MAX_WINDOW).min_by_key(|&c| windows(c) * (10 * points + 28 * (1 << (c - 1)))).unwrap_or(MAX_WINDOW)
}

/// Digits d_i in [-2^(c-1), 2^(c-1)] with sum d_i 2^(ci) = scalar, or = scalar - order for scalars above half of it.
fn signed_digits(scalar: &BigInt<4>, c: usize, out: &mut [i16]) {
    let mut magnitude = *scalar;
    let negative = *scalar > Fr::MODULUS_MINUS_ONE_DIV_TWO;
    if negative {
        magnitude = Fr::MODULUS;
        magnitude.sub_with_borrow(scalar);
    }
    let mut carry = 0;
    for (i, digit) in out.iter_mut().enumerate() {
        let (limb, shift) = (i * c / 64, i * c % 64);
        let low = magnitude.0.get(limb).map_or(0, |x| x >> shift);
        let high = if shift + c > 64 { magnitude.0.get(limb + 1).map_or(0, |x| x << (64 - shift)) } else { 0 };
        let mut d = ((low | high) & ((1 << c) - 1)) as i32 + carry;
        carry = i32::from(d > 1 << (c - 1));
        d -= carry << c;
        *digit = if negative { -d } else { d } as i16;
    }
}

/// The sum of scalars[i] * bases[i].
pub fn msm<G: VariableBaseMSM<ScalarField = Fr>>(bases: &[G::MulBase], scalars: &[BigInt<4>]) -> G {
    assert_eq!(bases.len(), scalars.len(), "msm: one scalar per base");
    let full = scalars.par_iter().filter(|s| s.num_bits() > SHORT_BITS).count();
    let c = window_size(full.max(1));
    let n = windows(c);
    let mut digits = Zeroizing::new(vec![0i16; n * scalars.len()]);
    digits.par_chunks_exact_mut(n).zip(scalars).for_each(|(d, s)| signed_digits(s, c, d));
    let sums: Vec<G> = (0..n)
        .into_par_iter()
        .with_max_len(1)
        .map(|i| {
            let mut buckets = vec![G::ZERO_BUCKET; 1 << (c - 1)];
            for (d, base) in digits.iter().skip(i).step_by(n).zip(bases) {
                match *d {
                    0 => {}
                    d if d > 0 => buckets[d as usize - 1] += base,
                    d => buckets[-i32::from(d) as usize - 1] -= base,
                }
            }
            let (mut running, mut sum) = (G::ZERO_BUCKET, G::ZERO_BUCKET);
            for b in buckets.iter().rev() {
                running += b;
                sum += &running;
            }
            sum.into()
        })
        .collect();
    sums.iter().rev().fold(G::zero(), |mut acc, s| {
        if !acc.is_zero() {
            for _ in 0..c {
                acc.double_in_place();
            }
        }
        acc + s
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_bls12_381::{G1Affine, G1Projective, G2Projective};
    use ark_ec::CurveGroup;
    use ark_ff::{One, UniformRand, Zero};
    use rand::{Rng, SeedableRng, rngs::StdRng};

    fn agrees<G: CurveGroup<ScalarField = Fr>>(n: usize) {
        let mut rng = StdRng::seed_from_u64(n as u64);
        let half = Fr::from(Fr::MODULUS_MINUS_ONE_DIV_TWO);
        let edges = [Fr::zero(), Fr::one(), -Fr::one(), half, half + Fr::one(), Fr::from(u64::MAX), -Fr::from(1u64 << 31)];
        let mut bases: Vec<G> = (0..n).map(|_| G::rand(&mut rng)).collect();
        for i in (0..n).step_by(5) {
            bases[i] = if i % 2 == 0 { G::zero() } else { bases[0] };
        }
        let scalars: Vec<BigInt<4>> = (0..n)
            .map(|i| match i % 3 {
                0 => edges[rng.gen_range(0..edges.len())],
                1 => Fr::from(rng.r#gen::<bool>()),
                _ => Fr::rand(&mut rng),
            })
            .map(Fr::into_bigint)
            .collect();
        let bases = G::normalize_batch(&bases);
        assert_eq!(msm::<G>(&bases, &scalars), G::msm_bigint(&bases, &scalars), "{n} points");
    }

    #[test]
    fn equals_arkworks() {
        for n in [0, 1, 2, 7, 33, 300, 5000] {
            agrees::<G1Projective>(n);
            agrees::<G2Projective>(n.min(600));
        }
    }

    #[test]
    fn digits_add_up_for_every_window_size() {
        let mut rng = StdRng::seed_from_u64(1);
        let half = Fr::from(Fr::MODULUS_MINUS_ONE_DIV_TWO);
        let cases = [Fr::zero(), Fr::one(), -Fr::one(), half, half + Fr::one(), Fr::rand(&mut rng), Fr::rand(&mut rng)];
        for c in 2..=MAX_WINDOW {
            for x in cases {
                let mut d = vec![0i16; windows(c)];
                signed_digits(&x.into_bigint(), c, &mut d);
                assert!(d.iter().all(|d| i32::from(*d).abs() <= 1 << (c - 1)));
                let sum = d.iter().rev().fold(Fr::zero(), |acc, d| acc * Fr::from(1u64 << c) + Fr::from(i64::from(*d)));
                assert_eq!(sum, x, "window {c}");
            }
        }
        assert!(msm::<G1Projective>(&Vec::<G1Affine>::new(), &[]).is_zero());
    }
}
