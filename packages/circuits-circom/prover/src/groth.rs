//! Groth16 on BLS12-381 over a circom R1CS (arkworks), and the EIP-2537 byte encodings the Solidity verifier reads.
//!
//! Derived from nbls/src/groth.rs and nbls/src/r1cs.rs (noir-groth16-bls12-381, MIT OR Apache-2.0).

use crate::circom::{Lc, R1cs};
use ark_bls12_381::{Bls12_381, Fq, Fq2, Fr, G1Affine, G2Affine};
use ark_ec::AffineRepr;
use ark_ff::{BigInteger, PrimeField};
use ark_groth16::{Groth16, Proof, ProvingKey, VerifyingKey};
use ark_relations::gr1cs::{
    ConstraintSynthesizer, ConstraintSystemRef, LinearCombination, SynthesisError, Variable,
};
use ark_snark::SNARK;
use rand::rngs::OsRng;

pub const VK_FORMAT: &str = "howl-groth16-vk-v1";
pub const CURVE: &str = "BLS12-381";
/// Bytes of the verifier calldata proof: A (G1) || B (G2) || C (G1).
pub const PROOF_BYTES: usize = 512;
const G1_BYTES: usize = 128;
const G2_BYTES: usize = 256;
const FP_BYTES: usize = 64;
const FP_PAD: usize = 16;

/// A circom R1CS for arkworks. Wire 0 is arkworks' constant one, wires 1..=n_public become instance variables in
/// order and the rest witnesses; each circom constraint becomes one R1CS constraint. `witness` is `None` in setup.
pub struct CircomCircuit<'a> {
    pub r1cs: &'a R1cs,
    pub witness: Option<&'a [Fr]>,
}

impl ConstraintSynthesizer<Fr> for CircomCircuit<'_> {
    fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> Result<(), SynthesisError> {
        let n_public = self.r1cs.n_public();
        let n_wires = self.r1cs.n_wires as usize;
        let mut vars = Vec::with_capacity(n_wires);
        vars.push(Variable::One);
        for wire in 1..n_wires {
            let value = || self.witness.and_then(|w| w.get(wire).copied()).ok_or(SynthesisError::AssignmentMissing);
            let var = if wire <= n_public { cs.new_input_variable(value)? } else { cs.new_witness_variable(value)? };
            vars.push(var);
        }
        let lc = |terms: &Lc| {
            let mut out = LinearCombination::<Fr>::zero();
            for (wire, k) in terms {
                out += (*k, vars[*wire as usize]);
            }
            out
        };
        for c in &self.r1cs.constraints {
            let (a, b, cc) = (lc(&c.a), lc(&c.b), lc(&c.c));
            cs.enforce_r1cs_constraint(|| a.clone(), || b.clone(), || cc.clone())?;
        }
        Ok(())
    }
}

/// A development setup from the operating system's randomness: one party knows the toxic waste for a moment and
/// discards it. Never a ceremony; keys from it are test keys.
pub fn dev_setup(r: &R1cs) -> Result<ProvingKey<Bls12_381>, String> {
    let (pk, _vk) = Groth16::<Bls12_381>::circuit_specific_setup(CircomCircuit { r1cs: r, witness: None }, &mut OsRng)
        .map_err(|e| format!("setup failed: {e}"))?;
    Ok(pk)
}

#[derive(Debug)]
pub enum ProveError {
    InvalidWitness(String),
    Backend(SynthesisError),
}

impl std::fmt::Display for ProveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidWitness(message) => f.write_str(message),
            Self::Backend(error) => write!(f, "prove failed: {error}"),
        }
    }
}

/// Proves after checking the witness against every constraint: arkworks does not check satisfaction while proving.
pub fn prove(pk: &ProvingKey<Bls12_381>, r: &R1cs, w: &[Fr]) -> Result<Proof<Bls12_381>, ProveError> {
    r.check_witness(w).map_err(ProveError::InvalidWitness)?;
    Groth16::<Bls12_381>::prove(pk, CircomCircuit { r1cs: r, witness: Some(w) }, &mut OsRng)
        .map_err(ProveError::Backend)
}

pub fn verify(vk: &VerifyingKey<Bls12_381>, publics: &[Fr], proof: &Proof<Bls12_381>) -> Result<bool, String> {
    if publics.len() + 1 != vk.gamma_abc_g1.len() {
        return Ok(false);
    }
    Groth16::<Bls12_381>::verify(vk, publics, proof).map_err(|e| format!("verify failed: {e}"))
}

/// 32-byte big-endian hex of a scalar, no prefix.
pub fn fr_to_hex(x: &Fr) -> String {
    let b = x.into_bigint().to_bytes_be();
    format!("{}{}", "00".repeat(32 - b.len()), hex::encode(b))
}

/// Inverse of `fr_to_hex`; rejects anything at or above the order.
pub fn fr_from_hex(s: &str) -> Result<Fr, String> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    let bytes = hex::decode(s).map_err(|e| format!("bad hex field element {s}: {e}"))?;
    if bytes.len() != 32 {
        return Err(format!("field element must be 32 bytes, got {}", bytes.len()));
    }
    let x = Fr::from_be_bytes_mod_order(&bytes);
    if fr_to_hex(&x) != s.to_lowercase() {
        return Err(format!("field element {s} is not below the BLS12-381 scalar order"));
    }
    Ok(x)
}

fn fq_hex64(x: &Fq) -> String {
    let b = x.into_bigint().to_bytes_be();
    format!("{}{}", "00".repeat(FP_BYTES - b.len()), hex::encode(b))
}

/// EIP-2537 G1 encoding: x || y, each Fp in 64 bytes (16 zero bytes then 48 big-endian); infinity is 128 zero bytes.
pub fn g1_hex(p: &G1Affine) -> String {
    if p.is_zero() {
        return "00".repeat(G1_BYTES);
    }
    format!("{}{}", fq_hex64(&p.x), fq_hex64(&p.y))
}

fn fq2_hex(x: &Fq2) -> String {
    format!("{}{}", fq_hex64(&x.c0), fq_hex64(&x.c1))
}

/// EIP-2537 G2 encoding: x.c0 || x.c1 || y.c0 || y.c1, 64 bytes each.
pub fn g2_hex(p: &G2Affine) -> String {
    if p.is_zero() {
        return "00".repeat(G2_BYTES);
    }
    format!("{}{}", fq2_hex(&p.x), fq2_hex(&p.y))
}

fn fq_from_64(b: &[u8]) -> Result<Fq, String> {
    if b[..FP_PAD].iter().any(|x| *x != 0) {
        return Err("Fp element: the 16 padding bytes are not zero".into());
    }
    let x = Fq::from_be_bytes_mod_order(&b[FP_PAD..]);
    if x.into_bigint().to_bytes_be() != b[FP_PAD..] {
        return Err("Fp element is not below the BLS12-381 base field modulus".into());
    }
    Ok(x)
}

/// Decodes an EIP-2537 G1 point; it must be infinity or on the curve and in the prime-order subgroup.
pub fn g1_from_bytes(b: &[u8]) -> Result<G1Affine, String> {
    if b.len() != G1_BYTES {
        return Err(format!("G1 point must be {G1_BYTES} bytes, got {}", b.len()));
    }
    if b.iter().all(|x| *x == 0) {
        return Ok(G1Affine::zero());
    }
    let p = G1Affine::new_unchecked(fq_from_64(&b[..FP_BYTES])?, fq_from_64(&b[FP_BYTES..])?);
    if !p.is_on_curve() || !p.is_in_correct_subgroup_assuming_on_curve() {
        return Err("G1 point is not on the curve or not in the prime-order subgroup".into());
    }
    Ok(p)
}

/// Decodes an EIP-2537 G2 point; it must be infinity or on the curve and in the prime-order subgroup.
pub fn g2_from_bytes(b: &[u8]) -> Result<G2Affine, String> {
    if b.len() != G2_BYTES {
        return Err(format!("G2 point must be {G2_BYTES} bytes, got {}", b.len()));
    }
    if b.iter().all(|x| *x == 0) {
        return Ok(G2Affine::zero());
    }
    let f = |i: usize| fq_from_64(&b[i * FP_BYTES..(i + 1) * FP_BYTES]);
    let p = G2Affine::new_unchecked(Fq2::new(f(0)?, f(1)?), Fq2::new(f(2)?, f(3)?));
    if !p.is_on_curve() || !p.is_in_correct_subgroup_assuming_on_curve() {
        return Err("G2 point is not on the curve or not in the prime-order subgroup".into());
    }
    Ok(p)
}

/// Verifying key in EIP-2537 encoding, with beta, gamma and delta already negated for the pairing check
/// e(A,B) * e(alpha,-beta) * e(L,-gamma) * e(C,-delta) == 1.
pub fn vk_json(vk: &VerifyingKey<Bls12_381>, provenance: &str) -> serde_json::Value {
    serde_json::json!({
        "format": VK_FORMAT,
        "curve": CURVE,
        "encoding": "EIP-2537 (Fp as 64 bytes, Fp2 as c0||c1)",
        "provenance": provenance,
        "n_public": vk.gamma_abc_g1.len() - 1,
        "alpha_g1": g1_hex(&vk.alpha_g1),
        "neg_beta_g2": g2_hex(&-vk.beta_g2),
        "neg_gamma_g2": g2_hex(&-vk.gamma_g2),
        "neg_delta_g2": g2_hex(&-vk.delta_g2),
        "ic": vk.gamma_abc_g1.iter().map(g1_hex).collect::<Vec<_>>(),
    })
}

/// Proof and public inputs: `proof` is the 512-byte verifier calldata A (G1) || B (G2) || C (G1).
pub fn proof_json(proof: &Proof<Bls12_381>, publics: &[Fr]) -> serde_json::Value {
    serde_json::json!({
        "format": "howl-groth16-proof-v1",
        "curve": "BLS12-381",
        "proof": format!("{}{}{}", g1_hex(&proof.a), g2_hex(&proof.b), g1_hex(&proof.c)),
        "public_inputs": publics.iter().map(fr_to_hex).collect::<Vec<_>>(),
    })
}

/// Reads `proof_json` output back: the proof from its calldata bytes, so native verification checks exactly what a
/// contract would receive.
pub fn proof_from_json(j: &serde_json::Value) -> Result<(Proof<Bls12_381>, Vec<Fr>), String> {
    let hexed = j["proof"].as_str().ok_or("proof missing")?;
    let b = hex::decode(hexed).map_err(|e| format!("proof is not hex: {e}"))?;
    if b.len() != PROOF_BYTES {
        return Err(format!("proof must be {PROOF_BYTES} bytes, got {}", b.len()));
    }
    let proof = Proof {
        a: g1_from_bytes(&b[..G1_BYTES])?,
        b: g2_from_bytes(&b[G1_BYTES..G1_BYTES + G2_BYTES])?,
        c: g1_from_bytes(&b[G1_BYTES + G2_BYTES..])?,
    };
    let publics = j["public_inputs"]
        .as_array()
        .ok_or("public_inputs missing")?
        .iter()
        .map(|v| fr_from_hex(v.as_str().ok_or("public input is not a string")?))
        .collect::<Result<_, _>>()?;
    Ok((proof, publics))
}

pub fn write_bin<T: ark_serialize::CanonicalSerialize>(path: &std::path::Path, x: &T) -> Result<(), String> {
    let mut buf = Vec::new();
    x.serialize_uncompressed(&mut buf).map_err(|e| format!("serialize: {e}"))?;
    std::fs::write(path, buf).map_err(|e| format!("write {}: {e}", path.display()))
}

pub fn read_bin<T: ark_serialize::CanonicalDeserialize>(path: &std::path::Path) -> Result<T, String> {
    let buf = std::fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let mut rest = &buf[..];
    let x = T::deserialize_uncompressed(&mut rest).map_err(|e| format!("deserialize {}: {e}", path.display()))?;
    match rest.len() {
        0 => Ok(x),
        n => Err(format!("{}: {n} trailing bytes after the key", path.display())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::circom::{parse_r1cs, parse_wtns, tests as files};

    #[test]
    fn proves_and_verifies_through_the_calldata_encoding() {
        let r = parse_r1cs(&files::square_r1cs(&files::bls(), {
            let mut one = vec![1u8];
            one.resize(32, 0);
            one
        }))
        .expect("r1cs");
        let w = parse_wtns(&files::wtns(&files::bls(), &[1, 9, 4, 3])).expect("wtns");
        let pk = dev_setup(&r).expect("setup");
        let proof = prove(&pk, &r, &w).expect("prove");
        let publics = r.public_values(&w).expect("publics");
        let (decoded, publics_back) = proof_from_json(&proof_json(&proof, &publics)).expect("decode");
        assert_eq!(decoded, proof);
        assert_eq!(publics_back, publics);
        assert!(verify(&pk.vk, &publics, &decoded).expect("verify"));
        let mut bad = publics.clone();
        bad[1] += Fr::from(1u64);
        assert!(!verify(&pk.vk, &bad, &decoded).expect("verify"));
        assert!(!verify(&pk.vk, &publics[..1], &decoded).expect("verify"));
        let unsatisfied = parse_wtns(&files::wtns(&files::bls(), &[1, 10, 4, 3])).expect("wtns");
        assert!(matches!(prove(&pk, &r, &unsatisfied), Err(ProveError::InvalidWitness(_))));
    }

    #[test]
    fn rejects_off_curve_and_non_canonical_points() {
        let mut b = hex::decode(g1_hex(&G1Affine::generator())).expect("hex");
        assert!(g1_from_bytes(&b).is_ok());
        b[127] ^= 1;
        assert!(g1_from_bytes(&b).is_err(), "off curve");
        let mut padded = hex::decode(g1_hex(&G1Affine::generator())).expect("hex");
        padded[0] = 1;
        assert!(g1_from_bytes(&padded).is_err(), "padding");
        assert!(fr_from_hex("73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001").is_err());
    }
    #[test]
    fn a_key_file_with_trailing_bytes_is_refused() {
        let r = parse_r1cs(&files::square_r1cs(&files::bls(), {
            let mut one = vec![1u8];
            one.resize(32, 0);
            one
        }))
        .expect("r1cs");
        let pk = dev_setup(&r).expect("setup");
        let path = std::env::temp_dir().join(format!("howl-circom-prover-{}.vk.bin", std::process::id()));
        write_bin(&path, &pk.vk).expect("write");
        assert_eq!(read_bin::<VerifyingKey<Bls12_381>>(&path).expect("read"), pk.vk);
        let mut long = std::fs::read(&path).expect("bytes");
        long.push(0);
        std::fs::write(&path, &long).expect("write");
        let refused = read_bin::<VerifyingKey<Bls12_381>>(&path);
        std::fs::remove_file(&path).expect("remove");
        assert!(refused.is_err());
    }
}
