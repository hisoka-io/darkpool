//! Groth16 on BLS12-381 for circom circuits: readers for circom's `.r1cs` and `.wtns`, arkworks setup, proving and
//! verification, a phase-2 ceremony over a public phase-1 file, and a Solidity verifier through the EIP-2537
//! precompiles.

pub mod ceremony;
pub mod circom;
pub mod groth;
pub mod solidity;
