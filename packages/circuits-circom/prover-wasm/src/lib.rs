//! Groth16 on BLS12-381 for circom circuits, built for browsers: a compact bundle of proving key and constraint
//! matrices that is loaded once, and a prover that turns circom witness files into 512-byte EIP-2537 proofs.
//!
//! `bundle` is the file format, `prove` the prover, `verify` the check of a proof under a pinned verifying key, `web`
//! the JavaScript interface (wasm32 only). Everything else
//! comes from `howl-circom-prover`.

pub mod bundle;
mod msm;
pub mod prove;
pub mod verify;
#[cfg(target_arch = "wasm32")]
pub mod web;
