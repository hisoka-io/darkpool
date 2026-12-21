//! Phase-2 ceremony on Zcash's phase1radix2m10: three contributions, proofs with the resulting key, and one named
//! test per broken or tampered chain, key and phase-1 file. The phase-1 file is read from HOWL_PHASE1_DIR, by
//! default ../build/phase1 (node scripts/fetch-phase1.mjs 10).
//!
//! Derived from nbls/tests/ceremony.rs (noir-groth16-bls12-381, MIT OR Apache-2.0).

use ark_bls12_381::{Bls12_381, Fq, Fq2, Fr, G1Affine, G1Projective, G2Affine};
use ark_ec::{AffineRepr, CurveGroup};
use ark_ff::{BigInteger, Field, PrimeField, UniformRand};
use ark_groth16::Proof;
use ark_poly::{EvaluationDomain, GeneralEvaluationDomain};
use howl_circom_prover::ceremony::{self, Contribution, Params, Phase1};
use howl_circom_prover::circom::{Constraint, R1cs};
use howl_circom_prover::{groth, solidity};
use rand::rngs::OsRng;
use std::path::PathBuf;
use std::sync::OnceLock;

const ROWS: u32 = 700;
const PHASE1_FILE: &str = "phase1radix2m10";
const PHASE1_SIZE: usize = 1024;
const PHASE1_HEAD: usize = 96 + 96 + 192;

fn phase1_path() -> PathBuf {
    let dir = std::env::var("HOWL_PHASE1_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..").join("build").join("phase1"));
    dir.join(PHASE1_FILE)
}

/// Wire 1 is x (public), wire i + 1 = wire i squared plus wire i: ROWS constraints, a domain of 1024.
/// `extra_row` adds x * 1 = x, another circuit over the same wires.
fn circuit(extra_row: bool) -> R1cs {
    let one = Fr::from(1u64);
    let mut constraints: Vec<Constraint> = (1..=ROWS)
        .map(|prev| Constraint { a: vec![(prev, one)], b: vec![(prev, one)], c: vec![(prev + 1, one), (prev, -one)] })
        .collect();
    if extra_row {
        constraints.push(Constraint { a: vec![(1, one)], b: vec![(0, one)], c: vec![(1, one)] });
    }
    let n_wires = ROWS + 2;
    R1cs { n_wires, n_pub_out: 0, n_pub_in: 1, n_prv_in: 0, n_labels: u64::from(n_wires), constraints }
}

fn witness(x: u64) -> Vec<Fr> {
    let mut w = vec![Fr::from(1u64), Fr::from(x)];
    for _ in 0..ROWS {
        let prev = w[w.len() - 1];
        w.push(prev * prev + prev);
    }
    w
}

struct Fixture {
    p1: Phase1,
    r: R1cs,
    w: Vec<Fr>,
    /// steps[i] holds i contributions.
    steps: Vec<Params>,
}

impl Fixture {
    fn start(&self) -> &Params {
        &self.steps[0]
    }

    fn end(&self) -> Params {
        self.steps[3].clone()
    }
}

fn fixture() -> &'static Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let p1 = Phase1::read(&phase1_path()).expect("phase1radix2m10 missing: run node scripts/fetch-phase1.mjs 10");
        let r = circuit(false);
        let w = witness(3);
        r.check_witness(&w).expect("witness satisfies the circuit");
        let mut p = ceremony::initial(&r, &p1).expect("initial");
        let mut steps = vec![p.clone()];
        for _ in 0..3 {
            ceremony::contribute(&mut p).expect("contribute");
            steps.push(p.clone());
        }
        Fixture { p1, r, w, steps }
    })
}

fn rejected<T>(name: &str, res: Result<T, String>) -> String {
    match res {
        Ok(_) => panic!("{name}: accepted"),
        Err(e) => {
            println!("rejected {name}: {e}");
            e
        }
    }
}

fn rejected_with<T>(name: &str, res: Result<T, String>, part: &str) {
    let e = rejected(name, res);
    assert!(e.contains(part), "{name}: refused by another check: {e}");
}

/// The triple that verifies for any public inputs when gamma equals delta.
fn forged_proof(p: &Params, publics: &[Fr]) -> Proof<Bls12_381> {
    let ic = &p.pk.vk.gamma_abc_g1;
    let l: G1Projective = ic[0].into_group() + publics.iter().zip(&ic[1..]).map(|(x, p)| *p * x).sum::<G1Projective>();
    Proof { a: p.pk.vk.alpha_g1, b: p.pk.vk.beta_g2, c: (-l).into_affine() }
}

#[test]
fn three_contributions_verify_and_the_key_proves() {
    let f = fixture();
    f.p1.check().expect("phase-1 file consistent");
    for i in 0..3 {
        ceremony::verify_step(&f.steps[i], &f.steps[i + 1]).expect("honest step");
    }
    let p = f.end();
    let hashes = ceremony::verify_chain(f.start(), &p).expect("honest chain");
    assert_eq!(hashes.len(), 3);
    ceremony::check_exportable(&p).expect("exportable");
    let publics = f.r.public_values(&f.w).expect("publics");
    let proof = groth::prove(&p.pk, &f.r, &f.w).expect("prove");
    assert!(groth::verify(&p.pk.vk, &publics, &proof).expect("verify"));
    assert!(!groth::verify(&p.pk.vk, &[Fr::from(4u64)], &proof).expect("verify"));
    let proof0 = groth::prove(&f.start().pk, &f.r, &f.w).expect("prove");
    assert!(!groth::verify(&p.pk.vk, &publics, &proof0).expect("verify"), "a proof under delta = 1 verified");
}

#[test]
fn fork_is_rejected() {
    let f = fixture();
    let mut fork = f.steps[1].clone();
    ceremony::contribute(&mut fork).expect("contribute");
    rejected("fork", ceremony::verify_step(&f.steps[2], &fork));
}

#[test]
fn dropped_contribution_is_rejected() {
    let f = fixture();
    let mut dropped = f.end();
    dropped.contributions.remove(1);
    rejected("dropped", ceremony::verify_chain(f.start(), &dropped));
}

#[test]
fn reordered_contributions_are_rejected() {
    let f = fixture();
    let mut swapped = f.end();
    swapped.contributions.swap(0, 1);
    rejected("reordered", ceremony::verify_chain(f.start(), &swapped));
}

fn with_tampered_l(f: &Fixture) -> Params {
    let mut p = f.end();
    p.pk.l_query[7] = (p.pk.l_query[7].into_group() + G1Affine::generator()).into_affine();
    p
}

fn with_tampered_h(f: &Fixture) -> Params {
    let mut p = f.end();
    p.pk.h_query[3] = (p.pk.h_query[3] * Fr::from(2u64)).into_affine();
    p
}

#[test]
fn tampered_l_is_rejected_by_the_chain_check() {
    let f = fixture();
    rejected("tampered L", ceremony::verify_chain(f.start(), &with_tampered_l(f)));
}

#[test]
fn tampered_l_is_rejected_by_the_step_check() {
    let f = fixture();
    rejected("tampered L step", ceremony::verify_step(&f.steps[2], &with_tampered_l(f)));
}

#[test]
fn tampered_h_is_rejected_by_the_chain_check() {
    let f = fixture();
    rejected("tampered H", ceremony::verify_chain(f.start(), &with_tampered_h(f)));
}

#[test]
fn tampered_h_is_rejected_by_the_step_check() {
    let f = fixture();
    rejected("tampered H step", ceremony::verify_step(&f.steps[2], &with_tampered_h(f)));
}

/// Delta replaced and both queries rescaled consistently, by a scalar the chain holds no proof for.
#[test]
fn delta_without_proof_of_knowledge_is_rejected() {
    let f = fixture();
    let mut p = f.end();
    let k = Fr::rand(&mut OsRng);
    p.pk.delta_g1 = (p.pk.delta_g1 * k).into_affine();
    p.pk.vk.delta_g2 = (p.pk.vk.delta_g2 * k).into_affine();
    let k_inv = k.inverse().expect("non-zero");
    for q in p.pk.l_query.iter_mut().chain(p.pk.h_query.iter_mut()) {
        *q = (*q * k_inv).into_affine();
    }
    p.contributions.last_mut().expect("three contributions").delta_after = p.pk.delta_g1;
    rejected("delta without proof of knowledge", ceremony::verify_chain(f.start(), &p));
}

#[test]
fn parameters_of_another_circuit_are_rejected() {
    let f = fixture();
    let other = ceremony::initial(&circuit(true), &f.p1).expect("initial");
    rejected("other circuit", ceremony::verify_chain(&other, &f.end()));
}

#[test]
fn tampered_ic_is_rejected() {
    let f = fixture();
    let mut p = f.end();
    p.pk.vk.gamma_abc_g1[1] = (p.pk.vk.gamma_abc_g1[1].into_group() + G1Affine::generator()).into_affine();
    rejected("tampered IC", ceremony::verify_chain(f.start(), &p));
}

#[test]
fn edited_transcript_is_rejected() {
    let f = fixture();
    let mut p = f.end();
    p.contributions[2].transcript[0] ^= 1;
    rejected("edited transcript", ceremony::verify_chain(f.start(), &p));
}

#[test]
fn earlier_record_rewritten_in_a_step_is_rejected() {
    let f = fixture();
    let mut p = f.end();
    p.contributions[0].transcript[5] ^= 1;
    rejected("earlier record rewritten in a step", ceremony::verify_step(&f.steps[2], &p));
}

/// Every query and proof of knowledge of the relabelled chain is consistent: only the cs_hash comparison refuses it.
#[test]
fn chain_under_another_cs_hash_is_rejected() {
    let f = fixture();
    let mut start = f.start().clone();
    start.cs_hash[0] ^= 1;
    let mut p = start.clone();
    for _ in 0..3 {
        ceremony::contribute(&mut p).expect("contribute");
    }
    ceremony::verify_chain(&start, &p).expect("relabelled chain is internally consistent");
    rejected("chain under another cs_hash", ceremony::verify_chain(f.start(), &p));
}

#[test]
fn step_under_another_cs_hash_is_rejected() {
    let f = fixture();
    let mut p = f.steps[2].clone();
    p.cs_hash[0] ^= 1;
    ceremony::contribute(&mut p).expect("contribute");
    rejected("step under another cs_hash", ceremony::verify_step(&f.steps[2], &p));
}

#[test]
fn file_round_trip_then_truncated_file_is_rejected() {
    let f = fixture();
    let dir = std::env::temp_dir().join(format!("howl-ceremony-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let file = dir.join("p3.bin");
    ceremony::write(&f.end(), &file).expect("write");
    let back = ceremony::read(&file).expect("read");
    ceremony::verify_chain(f.start(), &back).expect("round trip");
    let bytes = std::fs::read(&file).expect("read bytes");
    std::fs::write(&file, &bytes[..bytes.len() - 1]).expect("write truncated");
    rejected("truncated file", ceremony::read(&file));
    let mut long = bytes.clone();
    long.push(0);
    std::fs::write(&file, &long).expect("write extended");
    rejected("trailing byte", ceremony::read(&file));
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn export_refuses_parameters_with_no_contribution() {
    let f = fixture();
    let e = rejected("no contribution", ceremony::check_exportable(f.start()));
    assert!(e.contains("no contribution"), "{e}");
}

/// A chain record is present, but delta is back at gamma.
#[test]
fn export_refuses_gamma_equal_delta() {
    let f = fixture();
    let mut p = f.end();
    p.pk.vk.delta_g2 = G2Affine::generator();
    assert_eq!(p.pk.vk.gamma_g2, p.pk.vk.delta_g2);
    let e = rejected("gamma equals delta", ceremony::check_exportable(&p));
    assert!(e.contains("gamma equals delta"), "{e}");
}

/// Why `check_exportable` exists: under gamma = delta a proof made without any witness verifies for any statement.
#[test]
fn forged_proof_verifies_only_while_gamma_equals_delta() {
    let f = fixture();
    let lie = [Fr::from(424242u64)];
    let forged_verifies = |p: &Params| groth::verify(&p.pk.vk, &lie, &forged_proof(p, &lie)).expect("verify");
    assert!(forged_verifies(f.start()), "the forgery must verify while gamma equals delta");
    assert!(!forged_verifies(&f.end()), "the forgery verified after three contributions");
}

#[test]
fn phase1_with_a_flipped_byte_is_rejected() {
    let mut bytes = std::fs::read(phase1_path()).expect("phase-1 file");
    bytes[PHASE1_HEAD + 96 * 5 + 40] ^= 1;
    let dir = std::env::temp_dir().join(format!("howl-phase1-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let file = dir.join(PHASE1_FILE);
    std::fs::write(&file, &bytes).expect("write");
    rejected("flipped byte", Phase1::read(&file).map(|_| ()));
    std::fs::write(&file, &bytes[..bytes.len() - 1]).expect("write");
    rejected("short file", Phase1::read(&file).map(|_| ()));
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn phase1_with_a_misplaced_coefficient_is_rejected() {
    let mut p1 = fixture().p1.clone();
    p1.coeffs_g1[5] = p1.coeffs_g1[6];
    rejected("misplaced coefficient", p1.check());
}

#[test]
fn phase1_with_a_misplaced_alpha_coefficient_is_rejected() {
    let mut p1 = fixture().p1.clone();
    p1.alpha_coeffs_g1.swap(5, 6);
    let e = rejected("misplaced alpha coefficient", p1.check());
    assert!(e.contains("alpha coefficients"), "{e}");
}

#[test]
fn phase1_with_a_misplaced_beta_coefficient_is_rejected() {
    let mut p1 = fixture().p1.clone();
    p1.beta_coeffs_g1.swap(5, 6);
    let e = rejected("misplaced beta coefficient", p1.check());
    assert!(e.contains("beta coefficients"), "{e}");
}

#[test]
fn phase1_with_a_broken_h_chain_is_rejected() {
    let mut p1 = fixture().p1.clone();
    p1.h[PHASE1_SIZE - 2] = p1.h[10];
    let e = rejected("broken tau chain", p1.check());
    assert!(e.contains("tau chain"), "{e}");
}

/// The chain of ratios holds, but h_0 is twice the vanishing polynomial at tau.
#[test]
fn phase1_with_scaled_h_terms_is_rejected() {
    let mut p1 = fixture().p1.clone();
    for h in p1.h.iter_mut() {
        *h = (*h * Fr::from(2u64)).into_affine();
    }
    let e = rejected("scaled H terms", p1.check());
    assert!(e.contains("h_0"), "{e}");
}

/// A consistent Lagrange basis listed for omega^-1 instead of omega: not the domain arkworks proves over.
#[test]
fn phase1_in_another_domain_order_is_rejected() {
    let mut p1 = fixture().p1.clone();
    p1.coeffs_g1[1..].reverse();
    p1.coeffs_g2[1..].reverse();
    p1.alpha_coeffs_g1[1..].reverse();
    p1.beta_coeffs_g1[1..].reverse();
    let e = rejected("another domain order", p1.check());
    assert!(e.contains("tau chain"), "{e}");
}

#[test]
fn phase1_of_another_size_is_refused_at_init() {
    let f = fixture();
    let mut small = f.p1.clone();
    small.coeffs_g1.truncate(PHASE1_SIZE / 2);
    let e = rejected("phase 1 of another size", ceremony::initial(&f.r, &small).map(|_| ()));
    assert!(e.contains("phase1radix2m10"), "{e}");
}

type Edit = fn(&mut Params);

fn double_g1(p: &mut G1Affine) {
    *p = (*p * Fr::from(2u64)).into_affine();
}

fn double_g2(p: &mut G2Affine) {
    *p = (*p * Fr::from(2u64)).into_affine();
}

/// One change per part a contribution must leave alone, with the message of the check that owns it.
fn fixed_part_edits() -> Vec<(&'static str, &'static str, Edit)> {
    const QUERY: &str = "A or B query changed";
    const KEY: &str = "alpha, beta, gamma or IC changed";
    vec![
        ("a_query", QUERY, |p| double_g1(&mut p.pk.a_query[3])),
        ("b_g1_query", QUERY, |p| double_g1(&mut p.pk.b_g1_query[3])),
        ("b_g2_query", QUERY, |p| double_g2(&mut p.pk.b_g2_query[3])),
        ("alpha_g1", KEY, |p| double_g1(&mut p.pk.vk.alpha_g1)),
        ("beta_g1", KEY, |p| double_g1(&mut p.pk.beta_g1)),
        ("beta_g2", KEY, |p| double_g2(&mut p.pk.vk.beta_g2)),
        ("gamma_g2", KEY, |p| double_g2(&mut p.pk.vk.gamma_g2)),
        ("gamma_g2 set to delta_g2", KEY, |p| p.pk.vk.gamma_g2 = p.pk.vk.delta_g2),
        ("IC", KEY, |p| double_g1(&mut p.pk.vk.gamma_abc_g1[1])),
    ]
}

#[test]
fn every_changed_fixed_part_is_rejected_by_the_chain_check() {
    let f = fixture();
    for (name, part, edit) in fixed_part_edits() {
        let mut p = f.end();
        edit(&mut p);
        rejected_with(name, ceremony::verify_chain(f.start(), &p), part);
    }
}

#[test]
fn every_changed_fixed_part_is_rejected_by_the_step_check() {
    let f = fixture();
    for (name, part, edit) in fixed_part_edits() {
        let mut p = f.end();
        edit(&mut p);
        rejected_with(name, ceremony::verify_step(&f.steps[2], &p), part);
    }
}

#[test]
fn changed_query_length_is_rejected_by_the_chain_check() {
    let f = fixture();
    let mut short_h = f.end();
    short_h.pk.h_query.pop();
    rejected_with("H one short", ceremony::verify_chain(f.start(), &short_h), "H or L query length changed");
    let mut short_l = f.end();
    short_l.pk.l_query.pop();
    rejected_with("L one short", ceremony::verify_chain(f.start(), &short_l), "H or L query length changed");
}

#[test]
fn changed_query_length_is_rejected_by_the_step_check() {
    let f = fixture();
    let mut short_h = f.end();
    short_h.pk.h_query.pop();
    rejected_with("H one short", ceremony::verify_step(&f.steps[2], &short_h), "query lengths differ");
}

/// delta_g2 times k with the H and L queries divided by k: consistent with each other, not with delta_g1.
fn rescale_delta_g2(p: &mut Params, k: Fr) {
    p.pk.vk.delta_g2 = (p.pk.vk.delta_g2 * k).into_affine();
    let k_inv = k.inverse().expect("non-zero");
    for q in p.pk.l_query.iter_mut().chain(p.pk.h_query.iter_mut()) {
        *q = (*q * k_inv).into_affine();
    }
}

/// steps[2] plus a third contribution of secret d whose record claims s_delta = s * ds and r_delta = r * dr.
/// Honest when ds = dr = d.
fn third_step(f: &Fixture, s: G1Affine, d: Fr, ds: Fr, dr: Fr) -> Params {
    let mut p = f.steps[2].clone();
    let s_delta = (s * ds).into_affine();
    let t = ceremony::transcript(&p.cs_hash, &p.contributions, &s, &s_delta);
    let r = ceremony::hash_to_g2(&t).expect("hash to curve");
    rescale_delta_g2(&mut p, d);
    p.pk.delta_g1 = (p.pk.delta_g1 * d).into_affine();
    let r_delta = (r * dr).into_affine();
    p.contributions.push(Contribution { delta_after: p.pk.delta_g1, s, s_delta, r_delta, transcript: t });
    p
}

/// A random s and secret d whose hand-built third step is accepted: each forged record differs from it in one value.
fn accepted_third_step(f: &Fixture) -> (G1Affine, Fr) {
    let (s, d) = (G1Projective::rand(&mut OsRng).into_affine(), Fr::rand(&mut OsRng));
    let p = third_step(f, s, d, d, d);
    ceremony::verify_chain(f.start(), &p).expect("hand-built chain");
    ceremony::verify_step(&f.steps[2], &p).expect("hand-built step");
    (s, d)
}

/// s_delta is not s to the secret, while r_delta and the new delta are.
#[test]
fn false_proof_of_knowledge_is_rejected_by_the_chain_check() {
    let f = fixture();
    let (s, d) = accepted_third_step(f);
    let p = third_step(f, s, d, d + d, d);
    rejected_with("false proof of knowledge", ceremony::verify_chain(f.start(), &p), "proof of knowledge fails");
}

#[test]
fn false_proof_of_knowledge_is_rejected_by_the_step_check() {
    let f = fixture();
    let (s, d) = accepted_third_step(f);
    let p = third_step(f, s, d, d + d, d);
    rejected_with("false proof of knowledge", ceremony::verify_step(&f.steps[2], &p), "proof of knowledge fails");
}

/// With s at infinity the proof-of-knowledge pairing holds for any r_delta.
#[test]
fn record_at_infinity_is_rejected_by_the_chain_check() {
    let f = fixture();
    let (_, d) = accepted_third_step(f);
    let p = third_step(f, G1Affine::identity(), d, d, d);
    rejected_with("s at infinity", ceremony::verify_chain(f.start(), &p), "point at infinity");
}

#[test]
fn record_at_infinity_is_rejected_by_the_step_check() {
    let f = fixture();
    let (_, d) = accepted_third_step(f);
    let p = third_step(f, G1Affine::identity(), d, d, d);
    rejected_with("s at infinity", ceremony::verify_step(&f.steps[2], &p), "point at infinity");
}

/// A valid proof of knowledge of k next to a delta moved by d.
#[test]
fn delta_moved_by_another_secret_is_rejected_by_the_chain_check() {
    let f = fixture();
    let (s, d) = accepted_third_step(f);
    let k = Fr::rand(&mut OsRng);
    let p = third_step(f, s, d, k, k);
    rejected_with("delta moved by another secret", ceremony::verify_chain(f.start(), &p), "delta does not follow");
}

#[test]
fn delta_moved_by_another_secret_is_rejected_by_the_step_check() {
    let f = fixture();
    let (s, d) = accepted_third_step(f);
    let k = Fr::rand(&mut OsRng);
    let p = third_step(f, s, d, k, k);
    rejected_with("delta moved by another secret", ceremony::verify_step(&f.steps[2], &p), "delta does not follow");
}

#[test]
fn delta_g1_off_the_last_record_is_rejected_by_the_chain_check() {
    let f = fixture();
    let mut p = f.end();
    double_g1(&mut p.pk.delta_g1);
    rejected_with("delta_g1 doubled", ceremony::verify_chain(f.start(), &p), "final delta_g1 is not");
}

#[test]
fn delta_g2_off_delta_g1_is_rejected_by_the_chain_check() {
    let f = fixture();
    let mut p = f.end();
    rescale_delta_g2(&mut p, Fr::rand(&mut OsRng));
    rejected_with("delta_g2 rescaled", ceremony::verify_chain(f.start(), &p), "delta_g1 and delta_g2 disagree");
}

/// delta_g1, delta_g2 and both queries moved together by a scalar the record does not hold.
#[test]
fn delta_g1_off_the_record_is_rejected_by_the_step_check() {
    let f = fixture();
    let mut p = f.end();
    let k = Fr::rand(&mut OsRng);
    rescale_delta_g2(&mut p, k);
    p.pk.delta_g1 = (p.pk.delta_g1 * k).into_affine();
    rejected_with("delta past the record", ceremony::verify_step(&f.steps[2], &p), "delta_g1 is not the contribution");
}

#[test]
fn delta_g2_off_delta_g1_is_rejected_by_the_step_check() {
    let f = fixture();
    let mut p = f.end();
    rescale_delta_g2(&mut p, Fr::rand(&mut OsRng));
    rejected_with("delta_g2 rescaled", ceremony::verify_step(&f.steps[2], &p), "delta_g1 and delta_g2 disagree");
}

/// An honest third step with an older record slipped in before it: every check of the last record holds.
#[test]
fn inserted_record_is_rejected_by_the_step_check() {
    let f = fixture();
    let (s, d) = accepted_third_step(f);
    let mut p = third_step(f, s, d, d, d);
    let copy = p.contributions[0].clone();
    p.contributions.insert(2, copy);
    rejected_with("inserted record", ceremony::verify_step(&f.steps[2], &p), "expected 3 contributions");
}

#[test]
fn edited_transcript_is_rejected_by_the_step_check() {
    let f = fixture();
    let mut p = f.end();
    p.contributions[2].transcript[0] ^= 1;
    rejected_with("edited transcript", ceremony::verify_step(&f.steps[2], &p), "transcript does not match");
}

#[test]
fn circuit_with_a_wire_in_no_constraint_is_refused_at_init() {
    let f = fixture();
    let mut r = circuit(false);
    r.n_wires += 1;
    r.n_labels += 1;
    rejected_with("unused wire", ceremony::initial(&r, &f.p1).map(|_| ()), "appears in no constraint");
}

#[test]
fn parameters_file_with_another_magic_is_rejected() {
    let f = fixture();
    let dir = std::env::temp_dir().join(format!("howl-magic-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let file = dir.join("p3.bin");
    ceremony::write(&f.end(), &file).expect("write");
    let mut bytes = std::fs::read(&file).expect("read bytes");
    bytes[0] ^= 1;
    std::fs::write(&file, &bytes).expect("write");
    let res = ceremony::read(&file).map(|_| ());
    std::fs::remove_dir_all(&dir).ok();
    rejected_with("another magic", res, "not a howl-circom phase-2 file");
}

#[test]
fn verifier_generator_refuses_gamma_equal_delta() {
    let f = fixture();
    let document = |p: &Params| groth::vk_json(&p.pk.vk, "test");
    solidity::verifier(&document(&f.end()), "V").expect("a key whose delta left gamma");
    rejected_with("gamma equals delta", solidity::verifier(&document(f.start()), "V"), "gamma equals delta");
}

#[test]
fn command_line_refuses_a_key_whose_gamma_equals_delta() {
    let f = fixture();
    let dir = std::env::temp_dir().join(format!("howl-cli-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let at = |name: &str| dir.join(name).to_str().expect("utf-8 path").to_owned();
    let run = |args: &[&str]| {
        let binary = env!("CARGO_BIN_EXE_howl-circom-prover");
        std::process::Command::new(binary).args(args).output().expect("run").status.code()
    };
    groth::write_bin(&dir.join("good.vk"), &f.end().pk.vk).expect("write");
    groth::write_bin(&dir.join("bad.vk"), &f.start().pk.vk).expect("write");
    assert_eq!(run(&["export-vk", &at("good.vk"), &at("good.json")]), Some(0));
    assert_eq!(run(&["verifier", &at("good.json"), "V", &at("good.sol")]), Some(0));
    assert_eq!(run(&["export-vk", &at("bad.vk"), &at("bad.json")]), Some(1), "export-vk took gamma equal to delta");
    assert!(!dir.join("bad.json").exists(), "export-vk wrote a refused key");
    let forged = serde_json::to_vec(&groth::vk_json(&f.start().pk.vk, "test")).expect("encode");
    std::fs::write(dir.join("bad.json"), forged).expect("write");
    assert_eq!(run(&["verifier", &at("bad.json"), "V", &at("bad.sol")]), Some(2), "verifier took gamma equal to delta");
    assert!(!dir.join("bad.sol").exists(), "verifier wrote a contract for a refused key");
    std::fs::remove_dir_all(&dir).ok();
}

const G1_AT: usize = PHASE1_HEAD;
const G2_AT: usize = PHASE1_HEAD + 96 * PHASE1_SIZE;

/// `Phase1::read` of these bytes under this file name.
fn read_phase1_bytes(tag: &str, name: &str, bytes: &[u8]) -> Result<(), String> {
    let dir = std::env::temp_dir().join(format!("howl-phase1-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let file = dir.join(name);
    std::fs::write(&file, bytes).expect("write");
    let res = Phase1::read(&file).map(|_| ());
    std::fs::remove_dir_all(&dir).ok();
    res
}

#[test]
fn phase1_file_of_another_length_or_name_is_rejected() {
    let bytes = std::fs::read(phase1_path()).expect("phase-1 file");
    read_phase1_bytes("name", PHASE1_FILE, &bytes).expect("the file as published");
    let mut long = bytes.clone();
    long.push(0);
    rejected_with("one byte long", read_phase1_bytes("name", PHASE1_FILE, &long), "bytes, expected");
    let short = &bytes[..bytes.len() - 1];
    rejected_with("one byte short", read_phase1_bytes("name", PHASE1_FILE, short), "bytes, expected");
    rejected_with("exponent 33", read_phase1_bytes("name", "phase1radix2m33", &bytes), "exponent must be");
    rejected_with("exponent 0", read_phase1_bytes("name", "phase1radix2m0", &bytes), "exponent must be");
    rejected_with("another name", read_phase1_bytes("name", "powers", &bytes), "expected a file named");
}

#[test]
fn phase1_with_a_flag_bit_set_is_rejected() {
    let bytes = std::fs::read(phase1_path()).expect("phase-1 file");
    let mut g1 = bytes.clone();
    g1[G1_AT + 96 * 5] |= 0x20;
    rejected_with("G1 flag", read_phase1_bytes("flag", PHASE1_FILE, &g1), "G1 point has flag bits");
    let mut g2 = bytes;
    g2[G2_AT + 192 * 5] |= 0x80;
    rejected_with("G2 flag", read_phase1_bytes("flag", PHASE1_FILE, &g2), "G2 point has flag bits");
}

/// x + p in place of x, for a coefficient whose x + p still leaves the three flag bits clear: the same point.
#[test]
fn phase1_with_a_coordinate_above_the_modulus_is_rejected() {
    let mut bytes = std::fs::read(phase1_path()).expect("phase-1 file");
    let at = (0..PHASE1_SIZE).map(|j| G1_AT + 96 * j).find(|at| bytes[*at] < 4).expect("a small x");
    let modulus = Fq::MODULUS.to_bytes_be();
    let mut carry = 0u16;
    for i in (0..48).rev() {
        let sum = u16::from(bytes[at + i]) + u16::from(modulus[i]) + carry;
        bytes[at + i] = sum as u8;
        carry = sum >> 8;
    }
    assert!(carry == 0 && bytes[at] & 0xe0 == 0, "x + p must fit below the flag bits");
    rejected_with("x + p", read_phase1_bytes("modulus", PHASE1_FILE, &bytes), "not below the base field modulus");
}

#[test]
fn phase1_with_a_g2_point_off_the_curve_is_rejected() {
    let mut bytes = std::fs::read(phase1_path()).expect("phase-1 file");
    bytes[G2_AT + 192 * 5 + 100] ^= 1;
    rejected_with("G2 flipped byte", read_phase1_bytes("g2", PHASE1_FILE, &bytes), "G2 point is not in the prime");
}

/// Points on the curve whose order is not the scalar field's.
#[test]
fn phase1_with_a_point_outside_the_subgroup_is_rejected() {
    let bytes = std::fs::read(phase1_path()).expect("phase-1 file");
    let be = |x: &Fq| x.into_bigint().to_bytes_be();
    let p = (1u64..)
        .filter_map(|x| G1Affine::get_point_from_x_unchecked(Fq::from(x), false))
        .find(|p| !p.is_in_correct_subgroup_assuming_on_curve())
        .expect("a G1 point outside the subgroup");
    assert!(p.is_on_curve());
    let mut g1 = bytes.clone();
    g1[G1_AT + 96 * 5..G1_AT + 96 * 6].copy_from_slice(&[be(&p.x), be(&p.y)].concat());
    rejected_with("G1 off the subgroup", read_phase1_bytes("sub", PHASE1_FILE, &g1), "G1 point is not in the prime");
    let q = (1u64..)
        .filter_map(|x| G2Affine::get_point_from_x_unchecked(Fq2::new(Fq::from(x), Fq::from(1u64)), false))
        .find(|q| !q.is_in_correct_subgroup_assuming_on_curve())
        .expect("a G2 point outside the subgroup");
    assert!(q.is_on_curve());
    let mut g2 = bytes;
    let q_bytes = [be(&q.x.c1), be(&q.x.c0), be(&q.y.c1), be(&q.y.c0)].concat();
    g2[G2_AT + 192 * 5..G2_AT + 192 * 6].copy_from_slice(&q_bytes);
    rejected_with("G2 off the subgroup", read_phase1_bytes("sub", PHASE1_FILE, &g2), "G2 point is not in the prime");
}

#[test]
fn phase1_with_lists_of_unequal_length_is_rejected() {
    let mut p1 = fixture().p1.clone();
    p1.coeffs_g2.pop();
    rejected_with("G2 list one short", p1.check(), "inconsistent lengths");
}

/// Every list of the size-m Lagrange basis at tau = 0 times m * c: the basis itself for c = 1 / m. Only the sum sees c.
fn basis_at_zero(m: usize, c: Fr) -> Phase1 {
    let (alpha, beta) = (Fr::rand(&mut OsRng), Fr::rand(&mut OsRng));
    let (g1, g2) = (G1Affine::generator(), G2Affine::generator());
    let mut h = vec![G1Affine::identity(); m - 1];
    h[0] = (g1 * (-c * Fr::from(m as u64))).into_affine();
    Phase1 {
        exp: 3,
        alpha_g1: (g1 * alpha).into_affine(),
        beta_g1: (g1 * beta).into_affine(),
        beta_g2: (g2 * beta).into_affine(),
        coeffs_g1: vec![(g1 * c).into_affine(); m],
        coeffs_g2: vec![(g2 * c).into_affine(); m],
        alpha_coeffs_g1: vec![(g1 * (alpha * c)).into_affine(); m],
        beta_coeffs_g1: vec![(g1 * (beta * c)).into_affine(); m],
        h,
    }
}

#[test]
fn phase1_not_summing_to_the_generator_is_rejected() {
    let eighth = Fr::from(8u64).inverse().expect("non-zero");
    basis_at_zero(8, eighth).check().expect("the basis at tau = 0");
    rejected_with("basis times two", basis_at_zero(8, eighth + eighth).check(), "do not sum to the G1 generator");
}

#[test]
fn phase1_whose_size_is_not_a_power_of_two_is_rejected() {
    let sixth = Fr::from(6u64).inverse().expect("non-zero");
    rejected_with("six coefficients", basis_at_zero(6, sixth).check(), "domain size mismatch");
}

/// e_1 = omega, e_2 = -(omega + 1), e_3 = 1: sum_j e_j = 0 and sum_j omega^j e_j = 0, so neither the sum nor tau moves.
fn offsets() -> [(usize, Fr); 3] {
    let w = GeneralEvaluationDomain::<Fr>::new(PHASE1_SIZE).expect("domain").group_gen();
    [(1, w), (2, -(w + Fr::ONE)), (3, Fr::ONE)]
}

/// G1, G2, alpha and beta lists moved together off the Lagrange basis: consistent with each other and with tau.
#[test]
fn phase1_with_a_basis_that_is_not_lagrange_is_rejected() {
    let mut p1 = fixture().p1.clone();
    for (j, k) in offsets() {
        p1.coeffs_g1[j] = (p1.coeffs_g1[j].into_group() + G1Affine::generator() * k).into_affine();
        p1.coeffs_g2[j] = (p1.coeffs_g2[j].into_group() + G2Affine::generator() * k).into_affine();
        p1.alpha_coeffs_g1[j] = (p1.alpha_coeffs_g1[j].into_group() + p1.alpha_g1 * k).into_affine();
        p1.beta_coeffs_g1[j] = (p1.beta_coeffs_g1[j].into_group() + p1.beta_g1 * k).into_affine();
    }
    rejected_with("moved basis", p1.check(), "not the Lagrange basis");
}

/// The G2 list and the alpha list moved together: the alpha check, which pairs those two, still holds.
#[test]
fn phase1_with_g2_coefficients_off_the_g1_ones_is_rejected() {
    let mut p1 = fixture().p1.clone();
    for (j, k) in offsets() {
        p1.coeffs_g2[j] = (p1.coeffs_g2[j].into_group() + G2Affine::generator() * k).into_affine();
        p1.alpha_coeffs_g1[j] = (p1.alpha_coeffs_g1[j].into_group() + p1.alpha_g1 * k).into_affine();
    }
    rejected_with("moved G2 list", p1.check(), "G1 and G2 Lagrange coefficients disagree");
}

#[test]
fn phase1_with_beta_g1_off_beta_g2_is_rejected() {
    let mut p1 = fixture().p1.clone();
    double_g1(&mut p1.beta_g1);
    rejected_with("beta_g1 doubled", p1.check(), "beta_g1 and beta_g2 disagree");
}
