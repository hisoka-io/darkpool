//! Verification under a pinned verifying key, on the bytes a verifier contract receives.

use ark_bls12_381::{Bls12_381, Fr};
use ark_groth16::{Proof, VerifyingKey};
use ark_serialize::CanonicalDeserialize;
use howl_circom_prover::groth::{PROOF_BYTES, fr_from_hex, g1_from_bytes, g2_from_bytes, verify as pairing_check};
use sha2::{Digest, Sha256};

const G1_BYTES: usize = 128;
const G2_BYTES: usize = 256;
const WORD_BYTES: usize = 32;

/// Reads a `vk.bin` whose SHA-256 is `pinned_sha256` (hex); any other bytes are refused.
pub fn decode_vk(buf: &[u8], pinned_sha256: &str) -> Result<VerifyingKey<Bls12_381>, String> {
    let got = hex::encode(Sha256::digest(buf));
    if got != pinned_sha256.to_ascii_lowercase() {
        return Err(format!("verifying key: sha256 is {got}, the caller pinned {pinned_sha256}"));
    }
    let mut rest = buf;
    let vk = VerifyingKey::deserialize_uncompressed(&mut rest).map_err(|e| format!("verifying key: {e}"))?;
    match rest.len() {
        0 => Ok(vk),
        n => Err(format!("verifying key: {n} trailing bytes")),
    }
}

/// True when the 512-byte proof holds for the public words (32 bytes big-endian each), false when the pairing check
/// refuses it; an error when a point is off the curve or outside the subgroup, or a word is not below the order.
pub fn verify(vk: &VerifyingKey<Bls12_381>, proof: &[u8], words: &[u8]) -> Result<bool, String> {
    if proof.len() != PROOF_BYTES {
        return Err(format!("proof must be {PROOF_BYTES} bytes, got {}", proof.len()));
    }
    if words.len() % WORD_BYTES != 0 {
        return Err(format!("public words must be {WORD_BYTES} bytes each, got {} bytes", words.len()));
    }
    let proof = Proof {
        a: g1_from_bytes(&proof[..G1_BYTES])?,
        b: g2_from_bytes(&proof[G1_BYTES..G1_BYTES + G2_BYTES])?,
        c: g1_from_bytes(&proof[G1_BYTES + G2_BYTES..])?,
    };
    let publics: Vec<Fr> =
        words.chunks_exact(WORD_BYTES).map(|w| fr_from_hex(&hex::encode(w))).collect::<Result<_, _>>()?;
    pairing_check(vk, &publics, &proof)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bundle::{Encoding, decode, encode};
    use crate::prove::prove;
    use crate::prove::tests::{circuit, wtns};
    use ark_serialize::CanonicalSerialize;
    use howl_circom_prover::groth::dev_setup;

    const CLOCK: &dyn Fn() -> f64 = &|| 0.0;

    fn sha(b: &[u8]) -> String {
        hex::encode(Sha256::digest(b))
    }

    #[test]
    fn accepts_its_own_proof_and_refuses_every_change() {
        let r1cs = circuit();
        let pk = dev_setup(&r1cs).expect("setup");
        let file = encode(&pk, &r1cs, Encoding::Compressed).expect("encode");
        let (key, _) = decode(&file, &sha(&file), CLOCK).expect("decode");
        let mut vk_file = vec![];
        pk.vk.serialize_uncompressed(&mut vk_file).expect("vk bytes");
        let vk = decode_vk(&vk_file, &sha(&vk_file)).expect("vk");

        let proven = prove(&key, &mut wtns(&[1, 109, 5, 7, 35, 9]), CLOCK).expect("prove");
        let (proof, words) = (proven.proof_bytes().expect("bytes"), proven.public_bytes().expect("words"));
        assert_eq!(verify(&vk, &proof, &words), Ok(true));

        for i in 0..words.len() {
            let mut changed = words.clone();
            changed[i] ^= 1;
            assert_ne!(verify(&vk, &proof, &changed), Ok(true), "word byte {i}");
        }
        for i in 0..proof.len() {
            let mut flipped = proof.clone();
            flipped[i] ^= 1;
            assert_ne!(verify(&vk, &flipped, &words), Ok(true), "proof byte {i}");
        }
        assert_eq!(verify(&vk, &proof, &words[..32]), Ok(false));
        assert!(verify(&vk, &proof[..511], &words).is_err());
        let longer = [proof.as_slice(), &[0]].concat();
        assert_eq!(verify(&vk, &longer, &words), Err("proof must be 512 bytes, got 513".into()));
        assert!(verify(&vk, &proof, &words[..33]).is_err());
        assert!(verify(&vk, &proof, &[0xff; 64]).is_err());

        let other = dev_setup(&r1cs).expect("setup");
        let mut other_file = vec![];
        other.vk.serialize_uncompressed(&mut other_file).expect("vk bytes");
        let other_vk = decode_vk(&other_file, &sha(&other_file)).expect("vk");
        assert_eq!(verify(&other_vk, &proof, &words), Ok(false));

        assert!(decode_vk(&vk_file, &sha(&other_file)).is_err());
        let mut long = vk_file.clone();
        long.push(0);
        assert!(decode_vk(&long, &sha(&long)).is_err());
    }
}
