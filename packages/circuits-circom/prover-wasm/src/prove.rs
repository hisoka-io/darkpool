//! The Groth16 prover over a loaded bundle.
//!
//! Follows ark-groth16 0.6.0 (src/prover.rs, src/r1cs_to_qap.rs, MIT OR Apache-2.0) step by step, so the same witness
//! and the same r and s give the same proof; the tests hold it to that. It differs in reading the matrices directly
//! instead of synthesizing the circuit for every proof, in its multi-scalar multiplication (see `msm`), in refusing a
//! witness that breaks a constraint, in returning an error when there is no randomness, in timing its steps, and in
//! overwriting the witness and what it computes from it before the memory is given back.

use crate::bundle::{Bundle, Matrix, Timings};
use crate::msm::msm;
use ark_bls12_381::{Bls12_381, Fr, G1Projective, G2Projective};
use ark_ec::CurveGroup;
use ark_ff::{AdditiveGroup, BigInt, FftField, Field, One, PrimeField};
use ark_groth16::Proof;
use ark_poly::EvaluationDomain;
use howl_circom_prover::circom::parse_wtns;
use howl_circom_prover::groth::{PROOF_BYTES, fr_to_hex, g1_hex, g2_hex};
use rand::{RngCore, rngs::OsRng};
use rayon::prelude::*;
use zeroize::{Zeroize, Zeroizing};

pub struct Proven {
    pub proof: Proof<Bls12_381>,
    pub publics: Vec<Fr>,
    pub timings: Timings,
}

impl Proven {
    /// The verifier calldata A (G1) || B (G2) || C (G1).
    pub fn proof_bytes(&self) -> Result<Vec<u8>, String> {
        let hexed = [g1_hex(&self.proof.a), g2_hex(&self.proof.b), g1_hex(&self.proof.c)].concat();
        let bytes = hex::decode(hexed).map_err(|e| format!("proof encoding: {e}"))?;
        if bytes.len() != PROOF_BYTES {
            return Err(format!("proof encoding: {} bytes, expected {PROOF_BYTES}", bytes.len()));
        }
        Ok(bytes)
    }

    /// The public words, 32 bytes big-endian each.
    pub fn public_bytes(&self) -> Result<Vec<u8>, String> {
        let hexed: String = self.publics.iter().map(fr_to_hex).collect();
        hex::decode(hexed).map_err(|e| format!("public words encoding: {e}"))
    }
}

/// Proves the witness in a circom `.wtns` file with fresh randomness from the operating system or browser, and
/// overwrites the file with zeros whatever the outcome.
pub fn prove(key: &Bundle, wtns: &mut [u8], now: &dyn Fn() -> f64) -> Result<Proven, String> {
    let proven = blinding(&mut OsRng).and_then(|(r, s)| prove_with(key, wtns, r, s, now));
    wtns.zeroize();
    proven
}

/// Two scalars, each reduced from 512 bits so that it is uniform up to 2^-256.
fn blinding(source: &mut impl RngCore) -> Result<(Fr, Fr), String> {
    let mut bytes = [0u8; 128];
    source
        .try_fill_bytes(&mut bytes)
        .map_err(|e| format!("no proof made: the system or browser gave no secure randomness ({e})"))?;
    let (r, s) = bytes.split_at(64);
    Ok((Fr::from_le_bytes_mod_order(r), Fr::from_le_bytes_mod_order(s)))
}

fn rows_times_witness(key: &Bundle, m: &Matrix, w: &[Fr], out: &mut [Fr]) {
    let one = key.coefficients.iter().position(Fr::is_one);
    let minus_one = key.coefficients.iter().position(|k| *k == -Fr::one());
    out.par_iter_mut().take(key.n_constraints).enumerate().for_each(|(i, x)| {
        *x = m.row(i).iter().fold(Fr::ZERO, |sum, (wire, k)| {
            let (value, k) = (w[*wire as usize], *k as usize);
            match Some(k) {
                k if k == one => sum + value,
                k if k == minus_one => sum - value,
                _ => sum + value * key.coefficients[k],
            }
        });
    });
}

/// `r` and `s` hide the witness: a proof made with known or repeated ones is not zero-knowledge.
pub(crate) fn prove_with(key: &Bundle, wtns: &[u8], r: Fr, s: Fr, now: &dyn Fn() -> f64) -> Result<Proven, String> {
    let mut timings = Timings::new();
    let mut at = now();
    let mut lap = |name| {
        let t = now();
        timings.push((name, t - at));
        at = t;
    };
    let w = Zeroizing::new(parse_wtns(wtns)?);
    if w.len() != key.n_wires {
        return Err(format!(
            "witness has {} values but the bundle has {} wires: they come from different compilations",
            w.len(),
            key.n_wires
        ));
    }
    if !w[0].is_one() {
        return Err("witness value 0 is not the constant one".into());
    }
    lap("witness_parse");

    let size = key.domain.size();
    let mut a = Zeroizing::new(vec![Fr::ZERO; size]);
    let mut b = Zeroizing::new(vec![Fr::ZERO; size]);
    let mut c = Zeroizing::new(vec![Fr::ZERO; size]);
    for (m, out) in key.matrices.iter().zip([&mut *a, &mut *b, &mut *c]) {
        rows_times_witness(key, m, &w, out);
    }
    if let Some(i) = (0..key.n_constraints).into_par_iter().find_first(|&i| a[i] * b[i] != c[i]) {
        return Err(format!("witness does not satisfy constraint {i} of {}", key.n_constraints));
    }
    a[key.n_constraints..=key.n_constraints + key.n_public].copy_from_slice(&w[..=key.n_public]);
    lap("constraints");

    let coset = key.domain.get_coset(Fr::GENERATOR).ok_or("no coset of the FFT domain")?;
    for x in [&mut *a, &mut *b, &mut *c] {
        key.domain.ifft_in_place(x);
        coset.fft_in_place(x);
    }
    let z_inverse = key
        .domain
        .evaluate_vanishing_polynomial(Fr::GENERATOR)
        .inverse()
        .ok_or("the vanishing polynomial is zero on the coset")?;
    a.par_iter_mut().zip(&*b).zip(&*c).for_each(|((a, b), c)| *a = (*a * b - c) * z_inverse);
    drop((b, c));
    coset.ifft_in_place(&mut a);
    lap("fft");

    let h: Zeroizing<Vec<BigInt<4>>> = Zeroizing::new(a[..key.h.len()].par_iter().map(|x| x.into_bigint()).collect());
    drop(a);
    let scalars: Zeroizing<Vec<BigInt<4>>> = Zeroizing::new(w.par_iter().map(|x| x.into_bigint()).collect());
    let h_sum = msm::<G1Projective>(&key.h, &h);
    lap("msm_h");
    let l_sum = msm::<G1Projective>(&key.l, &scalars[key.n_public + 1..]);
    lap("msm_l");
    let a_sum = msm::<G1Projective>(&key.a, &scalars) + key.alpha_g1 + key.delta_g1 * r;
    lap("msm_a");
    let b1_sum = msm::<G1Projective>(&key.b_g1, &scalars) + key.beta_g1 + key.delta_g1 * s;
    lap("msm_b1");
    let b2_sum = msm::<G2Projective>(&key.b_g2, &scalars) + key.beta_g2 + key.delta_g2 * s;
    lap("msm_b2");
    let c_sum = a_sum * s + b1_sum * r - key.delta_g1 * (r * s) + l_sum + h_sum;
    let proof = Proof { a: a_sum.into_affine(), b: b2_sum.into_affine(), c: c_sum.into_affine() };
    lap("finish");
    Ok(Proven { proof, publics: w[1..=key.n_public].to_vec(), timings })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::bundle::{Encoding, decode, encode};
    use ark_groth16::Groth16;
    use howl_circom_prover::circom::{Constraint, R1cs};
    use howl_circom_prover::groth::{CircomCircuit, dev_setup, verify};
    use sha2::{Digest, Sha256};

    const CLOCK: &dyn Fn() -> f64 = &|| 0.0;

    /// Wires: one, out, x, y, xy, unused. xy = x * y; out = (3 xy + x - 1) * (xy - xy + 1), with a repeated wire.
    pub(crate) fn circuit() -> R1cs {
        let k = |x: i64| Fr::from(x);
        let constraints = vec![
            Constraint { a: vec![(2, k(1))], b: vec![(3, k(1))], c: vec![(4, k(1))] },
            Constraint {
                a: vec![(4, k(3)), (2, k(1)), (0, k(-1))],
                b: vec![(4, k(1)), (0, k(1)), (4, k(-1))],
                c: vec![(1, k(1))],
            },
            Constraint { a: vec![], b: vec![(2, k(7))], c: vec![] },
        ];
        R1cs { n_wires: 6, n_pub_out: 1, n_pub_in: 1, n_prv_in: 1, n_labels: 6, constraints }
    }

    pub(crate) fn wtns(values: &[u64]) -> Vec<u8> {
        let mut out = b"wtns".to_vec();
        let mut prime = vec![];
        prime.extend(Fr::MODULUS.0.iter().flat_map(|l| l.to_le_bytes()));
        out.extend([2u32, 2, 1].iter().flat_map(|x| x.to_le_bytes()));
        out.extend(40u64.to_le_bytes());
        out.extend(32u32.to_le_bytes());
        out.extend(&prime);
        out.extend((values.len() as u32).to_le_bytes());
        out.extend(2u32.to_le_bytes());
        out.extend((32 * values.len() as u64).to_le_bytes());
        for v in values {
            out.extend(v.to_le_bytes());
            out.extend([0u8; 24]);
        }
        out
    }

    fn sha(b: &[u8]) -> String {
        hex::encode(Sha256::digest(b))
    }

    #[test]
    fn equals_arkworks_for_the_same_randomness_in_both_encodings() {
        let r1cs = circuit();
        let pk = dev_setup(&r1cs).expect("setup");
        let values = [1u64, 107, 5, 7, 35, 9].map(|x| if x == 107 { 3 * 35 + 5 - 1 } else { x });
        let w: Vec<Fr> = values.iter().map(|x| Fr::from(*x)).collect();
        let (r, s) = (Fr::from(11u64), Fr::from(13u64));
        let circuit = CircomCircuit { r1cs: &r1cs, witness: Some(&w) };
        let reference = Groth16::<Bls12_381>::create_proof_with_reduction(circuit, &pk, r, s).expect("arkworks");
        for e in [Encoding::Compressed, Encoding::Uncompressed] {
            let file = encode(&pk, &r1cs, e).expect("encode");
            let (key, _) = decode(&file, &sha(&file), CLOCK).expect("decode");
            key.check_points().expect("points");
            let ours = prove_with(&key, &wtns(&values), r, s, CLOCK).expect("prove");
            assert_eq!(ours.proof, reference);
            assert_eq!(ours.publics, w[1..3]);
            assert!(verify(&pk.vk, &ours.publics, &ours.proof).expect("verify"));
            assert_eq!(ours.proof_bytes().expect("bytes").len(), PROOF_BYTES);
            let fresh = prove(&key, &mut wtns(&values), CLOCK).expect("prove");
            assert_ne!(fresh.proof, reference);
            assert!(verify(&pk.vk, &fresh.publics, &fresh.proof).expect("verify"));
        }
    }

    /// Gives its bytes once, then fails as a missing random source does.
    struct Source(Option<[u8; 128]>);

    impl RngCore for Source {
        fn next_u32(&mut self) -> u32 {
            unreachable!()
        }
        fn next_u64(&mut self) -> u64 {
            unreachable!()
        }
        fn fill_bytes(&mut self, out: &mut [u8]) {
            self.try_fill_bytes(out).expect("random source")
        }
        fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), rand::Error> {
            out.copy_from_slice(&self.0.take().ok_or_else(|| rand::Error::new("source is gone"))?);
            Ok(())
        }
    }

    #[test]
    fn blinding_uses_every_byte_and_reports_a_missing_source() {
        let mut bytes = [0u8; 128];
        bytes[0] = 7;
        bytes[63] = 1;
        for (i, limb) in Fr::MODULUS.0.iter().enumerate() {
            bytes[64 + 8 * i..72 + 8 * i].copy_from_slice(&limb.to_le_bytes());
        }
        bytes[64] += 4;
        let mut source = Source(Some(bytes));
        let two = Fr::from(2u64);
        assert_eq!(blinding(&mut source), Ok((two.pow([504]) + Fr::from(7u64), Fr::from(4u64))));
        let error = blinding(&mut source).expect_err("no source");
        assert!(error.contains("no secure randomness") && error.contains("source is gone"), "{error}");
    }

    #[test]
    fn leaves_no_witness_in_the_file_it_was_given() {
        let r1cs = circuit();
        let file = encode(&dev_setup(&r1cs).expect("setup"), &r1cs, Encoding::Compressed).expect("encode");
        let (key, _) = decode(&file, &sha(&file), CLOCK).expect("decode");
        for (values, proves) in [([1u64, 109, 5, 7, 35, 9], true), ([1, 108, 5, 7, 35, 9], false)] {
            let mut file = wtns(&values);
            assert_eq!(prove(&key, &mut file, CLOCK).is_ok(), proves);
            assert!(file.iter().all(|b| *b == 0), "the witness file still holds bytes");
        }
    }

    #[test]
    fn refuses_a_bad_witness_and_a_bad_bundle() {
        let r1cs = circuit();
        let file = encode(&dev_setup(&r1cs).expect("setup"), &r1cs, Encoding::Compressed).expect("encode");
        let (key, _) = decode(&file, &sha(&file), CLOCK).expect("decode");
        let refused = |v: &[u64]| prove(&key, &mut wtns(v), CLOCK).err().expect("refused");
        assert!(refused(&[1, 109, 5, 7, 36, 9]).contains("constraint 0"));
        assert!(refused(&[1, 108, 5, 7, 35, 9]).contains("constraint 1"));
        assert!(refused(&[1, 109, 5, 7, 35]).contains("5 values"));
        assert!(refused(&[2, 109, 5, 7, 35, 9]).contains("constant one"));

        assert!(decode(&file, &sha(b"other"), CLOCK).is_err());
        for change in [
            |f: &mut Vec<u8>| f.truncate(f.len() - 1),
            |f: &mut Vec<u8>| f.push(0),
            |f: &mut Vec<u8>| f[0] ^= 1,
            |f: &mut Vec<u8>| f[4] ^= 1,
            |f: &mut Vec<u8>| f[8] = 9,
            |f: &mut Vec<u8>| f[12] ^= 1,
        ] {
            let mut bad = file.clone();
            change(&mut bad);
            assert!(decode(&bad, &sha(&bad), CLOCK).is_err());
        }
    }
}
