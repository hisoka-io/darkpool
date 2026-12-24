//! Native tools around the browser prover.
//!
//!   howl-prover-bundle write <circuit.r1cs> <pk.bin> <out.bundle> [--uncompressed]   prints the sha256 to pin
//!   howl-prover-bundle bench <bundle> <witness.wtns> <proof prefix> <proofs>         times proofs, writes each as
//!                                                                                    <prefix><run>.json; threads from
//!                                                                                    RAYON_NUM_THREADS

use howl_circom_prover::{circom, groth};
use howl_circom_prover_wasm::{bundle, prove};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::process::exit;
use std::time::Instant;

fn die(e: impl std::fmt::Display) -> ! {
    eprintln!("howl-prover-bundle: {e}");
    exit(2)
}

fn read(p: &str) -> Vec<u8> {
    std::fs::read(p).unwrap_or_else(|e| die(format!("read {p}: {e}")))
}

fn write(p: &str, b: &[u8]) {
    std::fs::write(p, b).unwrap_or_else(|e| die(format!("write {p}: {e}")))
}

fn object(timings: &bundle::Timings) -> serde_json::Value {
    timings.iter().map(|(name, ms)| (name.to_string(), serde_json::json!((ms * 10.0).round() / 10.0))).collect::<serde_json::Map<_, _>>().into()
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let start = Instant::now();
    let now = move || start.elapsed().as_secs_f64() * 1000.0;
    match args[..] {
        ["write", r1cs, pk, out, ref flag @ ..] => {
            let encoding = match flag {
                [] => bundle::Encoding::Compressed,
                ["--uncompressed"] => bundle::Encoding::Uncompressed,
                _ => die("unknown option"),
            };
            let r = circom::parse_r1cs(&read(r1cs)).unwrap_or_else(|e| die(e));
            let pk = groth::read_bin(Path::new(pk)).unwrap_or_else(|e| die(e));
            let file = bundle::encode(&pk, &r, encoding).unwrap_or_else(|e| die(e));
            let sha = hex::encode(Sha256::digest(&file));
            let (key, _) = bundle::decode(&file, &sha, &now).unwrap_or_else(|e| die(e));
            key.check_points().unwrap_or_else(|e| die(e));
            write(out, &file);
            let infinite = |t: &[ark_bls12_381::G1Affine]| t.iter().filter(|p| ark_ec::AffineRepr::is_zero(*p)).count();
            println!(
                "{}",
                serde_json::json!({
                    "bundle": out, "sha256": sha, "bytes": file.len(), "encoding": format!("{encoding:?}"),
                    "constraints": key.n_constraints, "wires": key.n_wires, "public_words": key.n_public,
                    "coefficients": key.coefficients.len(),
                    "matrix_terms": key.matrices.iter().map(|m| m.terms.len()).collect::<Vec<_>>(),
                    "points": {"a": key.a.len(), "b": key.b_g2.len(), "l": key.l.len(), "h": key.h.len()},
                    "points_at_infinity": {"a": infinite(&key.a), "b": infinite(&key.b_g1), "l": infinite(&key.l)},
                })
            );
        }
        ["bench", file, wtns, out, proofs] => {
            let file = read(file);
            let sha = hex::encode(Sha256::digest(&file));
            let t = Instant::now();
            let (key, load) = bundle::decode(&file, &sha, &now).unwrap_or_else(|e| die(e));
            println!(
                "{}",
                serde_json::json!({"step": "load", "ms": t.elapsed().as_secs_f64() * 1000.0,
                    "threads": rayon::current_num_threads(), "steps_ms": object(&load)})
            );
            let wtns = read(wtns);
            for run in 0..proofs.parse::<usize>().unwrap_or_else(|e| die(e)) {
                let t = Instant::now();
                let p = prove::prove(&key, &mut wtns.clone(), &now).unwrap_or_else(|e| die(e));
                let ms = t.elapsed().as_secs_f64() * 1000.0;
                println!(
                    "{}",
                    serde_json::json!({"step": "prove", "run": run, "ms": ms,
                        "threads": rayon::current_num_threads(), "steps_ms": object(&p.timings)})
                );
                let j = groth::proof_json(&p.proof, &p.publics);
                write(&format!("{out}{run}.json"), format!("{j:#}\n").as_bytes());
            }
        }
        _ => die("usage: write <circuit.r1cs> <pk.bin> <out.bundle> [--uncompressed] | bench <bundle> <witness.wtns> <proof prefix> <proofs>"),
    }
}
