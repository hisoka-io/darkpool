//! howl-circom-prover command line. Every key `setup` writes is a TEST KEY: one party sees the toxic waste.
//! `ceremony export` writes the key of a phase-2 chain: it is as trustworthy as its most honest contributor.

use ark_bls12_381::Bls12_381;
use ark_groth16::{ProvingKey, VerifyingKey};
use howl_circom_prover::{ceremony, circom, groth, solidity};
use std::path::Path;
use std::time::Instant;

#[cfg(unix)]
mod resident_transfer;

const USAGE: &str = "usage:
  howl-circom-prover setup     <circuit.r1cs> <pk.bin> <vk.bin>                TEST KEY from OS randomness
  howl-circom-prover prove     <circuit.r1cs> <witness.wtns> <pk.bin> <proof.json>
  howl-circom-prover resident-transfer <r1cs> <r1cs sha256> <pk> <pk sha256> <vk> <vk sha256>  Unix only
  howl-circom-prover verify    <vk.bin> <proof.json>                           exit 0 on accept, 1 on reject
  howl-circom-prover export-vk <vk.bin> <vk.json>                              EIP-2537 encoding
  howl-circom-prover verifier  <vk.json> <ContractName> <out.sol>              EIP-2537 Solidity verifier
  howl-circom-prover ceremony check-phase1 <phase1radix2mN>                    pairing checks of a phase-1 file
  howl-circom-prover ceremony init         <circuit.r1cs> <phase1radix2mN> <params>    checks phase 1, writes the start
  howl-circom-prover ceremony contribute   <params in> <params out>            one contribution from OS randomness
  howl-circom-prover ceremony verify-step  <params before> <params after>      exactly one valid contribution added
  howl-circom-prover ceremony verify       <circuit.r1cs> <phase1radix2mN> <params>    checks phase 1, recomputes the
                                           start, verifies the whole chain
  howl-circom-prover ceremony export       <circuit.r1cs> <phase1radix2mN> <params> <pk.bin> <vk.bin>
                                           the same, then writes the keys
a key whose gamma equals delta is refused by ceremony export and export-vk (exit 1) and by verifier (exit 2)
errors exit 2; a refused phase-1 file, step, chain or key exits 1";

const TEST_KEY: &str = "TEST KEY: single-party development setup from OS randomness, not a ceremony";

fn die(msg: impl std::fmt::Display) -> ! {
    eprintln!("howl-circom-prover: {msg}");
    std::process::exit(2)
}

/// A file that was read and understood, and is refused.
fn refuse(msg: impl std::fmt::Display) -> ! {
    eprintln!("howl-circom-prover: {msg}");
    std::process::exit(1)
}

fn read(p: &str) -> Vec<u8> {
    std::fs::read(p).unwrap_or_else(|e| die(format!("read {p}: {e}")))
}

fn write(p: &str, bytes: &[u8]) {
    std::fs::write(p, bytes).unwrap_or_else(|e| die(format!("write {p}: {e}")))
}

fn read_json(p: &str) -> serde_json::Value {
    serde_json::from_slice(&read(p)).unwrap_or_else(|e| die(format!("parse {p}: {e}")))
}

fn write_json(p: &str, v: &serde_json::Value) {
    let s = serde_json::to_string_pretty(v).unwrap_or_else(|e| die(format!("encode {p}: {e}")));
    write(p, s.as_bytes())
}

fn load_r1cs(p: &str) -> circom::R1cs {
    circom::parse_r1cs(&read(p)).unwrap_or_else(|e| die(format!("{p}: {e}")))
}

fn report(v: serde_json::Value) {
    println!("{v}");
}

fn hashes_json(hashes: &[[u8; 64]]) -> Vec<String> {
    hashes.iter().map(ceremony::hex64).collect()
}

fn read_phase1(p: &str) -> ceremony::Phase1 {
    let p1 = ceremony::Phase1::read(Path::new(p)).unwrap_or_else(|e| refuse(format!("phase 1 refused: {e}")));
    p1.check().unwrap_or_else(|e| refuse(format!("phase 1 refused: {e}")));
    p1
}

/// The initial parameters, recomputed from the circuit and the phase-1 file.
fn ceremony_start(r1cs: &str, phase1: &str) -> ceremony::Params {
    let r = load_r1cs(r1cs);
    ceremony::initial(&r, &read_phase1(phase1)).unwrap_or_else(|e| die(e))
}

fn ceremony_command(args: &[String]) {
    let arg = |i: usize| args.get(i).map(String::as_str).unwrap_or_else(|| die(USAGE));
    let params = |p: &str| ceremony::read(Path::new(p)).unwrap_or_else(|e| die(e));
    let t = Instant::now();
    match args.first().map(String::as_str) {
        Some("check-phase1") => {
            let p1 = read_phase1(arg(1));
            report(serde_json::json!({"command": "ceremony check-phase1", "exponent": p1.exp,
                "coefficients": p1.coeffs_g1.len(), "seconds": t.elapsed().as_secs_f64()}));
        }
        Some("init") => {
            let r = load_r1cs(arg(1));
            let p1 = read_phase1(arg(2));
            let start = ceremony::initial(&r, &p1).unwrap_or_else(|e| die(e));
            ceremony::write(&start, Path::new(arg(3))).unwrap_or_else(|e| die(e));
            report(serde_json::json!({"command": "ceremony init", "cs_hash": ceremony::hex64(&start.cs_hash),
                "domain": p1.coeffs_g1.len(), "constraints": r.constraints.len(), "wires": r.n_wires,
                "public": r.n_public(), "seconds": t.elapsed().as_secs_f64()}));
        }
        Some("contribute") => {
            let mut p = params(arg(1));
            let h = ceremony::contribute(&mut p).unwrap_or_else(|e| die(e));
            ceremony::write(&p, Path::new(arg(2))).unwrap_or_else(|e| die(e));
            report(serde_json::json!({"command": "ceremony contribute", "index": p.contributions.len(),
                "hash": ceremony::hex64(&h), "seconds": t.elapsed().as_secs_f64()}));
        }
        Some("verify-step") => {
            let (before, after) = (params(arg(1)), params(arg(2)));
            let h = ceremony::verify_step(&before, &after).unwrap_or_else(|e| refuse(format!("step refused: {e}")));
            report(serde_json::json!({"command": "ceremony verify-step", "index": after.contributions.len(),
                "hash": ceremony::hex64(&h), "seconds": t.elapsed().as_secs_f64()}));
        }
        Some(command @ ("verify" | "export")) => {
            let start = ceremony_start(arg(1), arg(2));
            let p = params(arg(3));
            let hashes = ceremony::verify_chain(&start, &p).unwrap_or_else(|e| refuse(format!("chain refused: {e}")));
            if command == "export" {
                ceremony::check_exportable(&p).unwrap_or_else(|e| refuse(e));
                groth::write_bin(Path::new(arg(4)), &p.pk).unwrap_or_else(|e| die(e));
                groth::write_bin(Path::new(arg(5)), &p.pk.vk).unwrap_or_else(|e| die(e));
            }
            report(serde_json::json!({"command": format!("ceremony {command}"), "cs_hash": ceremony::hex64(&p.cs_hash),
                "contributions": hashes_json(&hashes), "gamma_equals_delta": p.pk.vk.gamma_g2 == p.pk.vk.delta_g2,
                "seconds": t.elapsed().as_secs_f64()}));
        }
        _ => die(USAGE),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let arg = |i: usize| args.get(i).map(String::as_str).unwrap_or_else(|| die(USAGE));
    match args.first().map(String::as_str) {
        Some("setup") => {
            let r = load_r1cs(arg(1));
            let t = Instant::now();
            let pk = groth::dev_setup(&r).unwrap_or_else(|e| die(e));
            let seconds = t.elapsed().as_secs_f64();
            groth::write_bin(Path::new(arg(2)), &pk).unwrap_or_else(|e| die(e));
            groth::write_bin(Path::new(arg(3)), &pk.vk).unwrap_or_else(|e| die(e));
            report(serde_json::json!({"command": "setup", "constraints": r.constraints.len(), "wires": r.n_wires,
                "public": r.n_public(), "seconds": seconds, "key": TEST_KEY}));
        }
        #[cfg(unix)]
        Some("resident-transfer") => {
            resident_transfer::run(&args[1..]).unwrap_or_else(|err| die(err));
        }
        Some("prove") => {
            let t0 = Instant::now();
            let r = load_r1cs(arg(1));
            let w = circom::parse_wtns(&read(arg(2))).unwrap_or_else(|e| die(format!("{}: {e}", arg(2))));
            let pk: ProvingKey<Bls12_381> = groth::read_bin(Path::new(arg(3))).unwrap_or_else(|e| die(e));
            let load_seconds = t0.elapsed().as_secs_f64();
            let t = Instant::now();
            let proof = groth::prove(&pk, &r, &w).unwrap_or_else(|e| die(e.to_string()));
            let seconds = t.elapsed().as_secs_f64();
            let publics = r.public_values(&w).unwrap_or_else(|e| die(e));
            if !groth::verify(&pk.vk, &publics, &proof).unwrap_or_else(|e| die(e)) {
                die("the fresh proof does not verify natively");
            }
            write_json(arg(4), &groth::proof_json(&proof, &publics));
            report(serde_json::json!({"command": "prove", "constraints": r.constraints.len(), "wires": r.n_wires,
                "public": r.n_public(), "load_seconds": load_seconds, "seconds": seconds}));
        }
        Some("verify") => {
            let vk: VerifyingKey<Bls12_381> = groth::read_bin(Path::new(arg(1))).unwrap_or_else(|e| die(e));
            let (proof, publics) = groth::proof_from_json(&read_json(arg(2))).unwrap_or_else(|e| die(e));
            let t = Instant::now();
            let ok = groth::verify(&vk, &publics, &proof).unwrap_or_else(|e| die(e));
            report(serde_json::json!({"command": "verify", "accepted": ok, "seconds": t.elapsed().as_secs_f64()}));
            std::process::exit(if ok { 0 } else { 1 });
        }
        Some("export-vk") => {
            let vk: VerifyingKey<Bls12_381> = groth::read_bin(Path::new(arg(1))).unwrap_or_else(|e| die(e));
            if vk.gamma_g2 == vk.delta_g2 {
                refuse("refusing a key whose gamma equals delta: a forged proof would verify");
            }
            write_json(arg(2), &groth::vk_json(&vk, TEST_KEY));
            report(serde_json::json!({"command": "export-vk", "public": vk.gamma_abc_g1.len() - 1}));
        }
        Some("verifier") => {
            let vk = read_json(arg(1));
            let sol = solidity::verifier(&vk, arg(2)).unwrap_or_else(|e| die(e));
            write(arg(3), sol.as_bytes());
            report(serde_json::json!({"command": "verifier", "contract": arg(2), "path": arg(3)}));
        }
        Some("ceremony") => ceremony_command(&args[1..]),
        _ => die(USAGE),
    }
}
