// SPDX-License-Identifier: Apache-2.0
//! Local, single-circuit worker for the pinned Howl Circom transfer.

use ark_bls12_381::Bls12_381;
use ark_groth16::{ProvingKey, VerifyingKey};
use ark_serialize::CanonicalDeserialize;
use howl_circom_prover::{circom, groth};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{self, Read, Write},
    os::fd::AsFd,
};
use zeroize::Zeroizing;

const MAX_ARTIFACT: u64 = 64 * 1024 * 1024;
const MAX_REQUESTS: usize = 16;
const MAX_WITNESS: usize = 2 * 1024 * 1024;
const TRANSFER_PUBLIC_WORDS: usize = 26;

struct Transfer {
    circuit: circom::R1cs,
    pk: ProvingKey<Bls12_381>,
}

fn read_pinned(path: &str, digest: &str) -> Result<Vec<u8>, String> {
    let expected = hex::decode(digest).map_err(|_| "invalid SHA-256 pin")?;
    if expected.len() != 32 {
        return Err("expected a 32-byte SHA-256 pin".into());
    }
    let mut bytes = Vec::new();
    File::open(path)
        .map_err(|e| format!("{path}: {e}"))?
        .take(MAX_ARTIFACT + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("{path}: {e}"))?;
    if bytes.len() as u64 > MAX_ARTIFACT {
        return Err(format!("{path}: artifact exceeds size limit"));
    }
    if Sha256::digest(&bytes)[..] != expected {
        return Err(format!("{path}: SHA-256 pin mismatch"));
    }
    Ok(bytes)
}

fn deserialize_checked<T: CanonicalDeserialize>(bytes: &[u8]) -> Result<T, String> {
    let mut input = bytes;
    let key = T::deserialize_uncompressed(&mut input)
        .map_err(|e| format!("checked key decoding failed: {e}"))?;
    if !input.is_empty() {
        return Err("trailing bytes in key".into());
    }
    Ok(key)
}

enum RequestError {
    InvalidWitness,
    Integrity,
}

impl Transfer {
    fn load(
        r1cs: &str,
        r1cs_pin: &str,
        pk: &str,
        pk_pin: &str,
        vk: &str,
        vk_pin: &str,
    ) -> Result<Self, String> {
        let circuit = circom::parse_r1cs(&read_pinned(r1cs, r1cs_pin)?)?;
        let verifying_key: VerifyingKey<Bls12_381> =
            deserialize_checked(&read_pinned(vk, vk_pin)?)?;
        let pk: ProvingKey<Bls12_381> = deserialize_checked(&read_pinned(pk, pk_pin)?)?;
        if verifying_key.gamma_g2 == verifying_key.delta_g2 {
            return Err("refusing a key whose gamma equals delta".into());
        }
        if pk.vk != verifying_key
            || circuit.n_public() != TRANSFER_PUBLIC_WORDS
            || verifying_key.gamma_abc_g1.len() != TRANSFER_PUBLIC_WORDS + 1
        {
            return Err("transfer circuit and pinned keys disagree".into());
        }
        Ok(Self { circuit, pk })
    }

    fn prove(&self, bytes: Zeroizing<Vec<u8>>) -> Result<Value, RequestError> {
        let witness =
            circom::parse_wtns_zeroizing(&bytes).map_err(|_| RequestError::InvalidWitness)?;
        drop(bytes);
        // The upstream prove function checks every constraint and samples fresh proof randomness.
        let proof =
            groth::prove(&self.pk, &self.circuit, &witness).map_err(|error| match error {
                groth::ProveError::InvalidWitness(_) => RequestError::InvalidWitness,
                groth::ProveError::Backend(_) => RequestError::Integrity,
            })?;
        let public = self
            .circuit
            .public_values(&witness)
            .map_err(|_| RequestError::Integrity)?;
        drop(witness);
        if !groth::verify(&self.pk.vk, &public, &proof).map_err(|_| RequestError::Integrity)? {
            return Err(RequestError::Integrity);
        }
        Ok(groth::proof_json(&proof, &public))
    }
}

fn frame(reader: &mut impl Read) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    let mut header = [0u8; 4];
    loop {
        match reader.read(&mut header[..1]) {
            Ok(0) => return Ok(None),
            Ok(_) => break,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    reader.read_exact(&mut header[1..])?;
    let size = u32::from_le_bytes(header) as usize;
    if size == 0 {
        return Ok(None);
    }
    if size > MAX_WITNESS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "witness frame exceeds size limit",
        ));
    }
    let mut data = Zeroizing::new(vec![0; size]);
    reader.read_exact(&mut data)?;
    Ok(Some(data))
}

fn write_line(out: &mut impl Write, value: &Value) -> io::Result<()> {
    serde_json::to_writer(&mut *out, value)?;
    out.write_all(b"\n")?;
    out.flush()
}

pub(super) fn run(args: &[String]) -> Result<(), String> {
    let [r1cs, r1cs_pin, pk, pk_pin, vk, vk_pin] = args else {
        return Err("usage: resident-transfer R1CS R1CS_SHA256 PK PK_SHA256 VK VK_SHA256".into());
    };
    let transfer = Transfer::load(r1cs, r1cs_pin, pk, pk_pin, vk, vk_pin)?;
    // Bypass Stdin's buffered reader so no read-ahead copy of a witness is retained.
    let fd = io::stdin()
        .as_fd()
        .try_clone_to_owned()
        .map_err(|e| e.to_string())?;
    let mut reader = File::from(fd);
    let mut out = io::stdout().lock();
    write_line(&mut out, &json!({
        "type": "ready", "version": 1, "circuit": "transfer", "public_words": TRANSFER_PUBLIC_WORDS,
        "max_requests": MAX_REQUESTS,
        "r1cs_sha256": r1cs_pin.to_ascii_lowercase(),
        "pk_sha256": pk_pin.to_ascii_lowercase(),
        "vk_sha256": vk_pin.to_ascii_lowercase(),
    })).map_err(|e| e.to_string())?;
    for _ in 0..MAX_REQUESTS {
        let Some(bytes) = frame(&mut reader).map_err(|e| e.to_string())? else {
            break;
        };
        let response = match transfer.prove(bytes) {
            Ok(proof) => json!({"type": "proof", "result": proof}),
            Err(RequestError::InvalidWitness) => json!({"type": "error"}),
            Err(RequestError::Integrity) => {
                write_line(&mut out, &json!({"type": "fatal"})).map_err(|e| e.to_string())?;
                break;
            }
        };
        write_line(&mut out, &response).map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{MAX_WITNESS, frame};
    use std::io::{Cursor, ErrorKind};

    #[test]
    fn reads_two_frames_then_stops() {
        let mut input = Cursor::new([2, 0, 0, 0, 9, 7, 1, 0, 0, 0, 8, 0, 0, 0, 0]);
        assert_eq!(frame(&mut input).unwrap().unwrap().as_slice(), &[9, 7]);
        assert_eq!(frame(&mut input).unwrap().unwrap().as_slice(), &[8]);
        assert!(frame(&mut input).unwrap().is_none());
        assert!(frame(&mut Cursor::new([])).unwrap().is_none());
    }

    #[test]
    fn refuses_oversized_and_truncated_frames() {
        let oversized = ((MAX_WITNESS + 1) as u32).to_le_bytes();
        assert_eq!(
            frame(&mut Cursor::new(oversized)).unwrap_err().kind(),
            ErrorKind::InvalidData
        );
        assert_eq!(
            frame(&mut Cursor::new([2, 0])).unwrap_err().kind(),
            ErrorKind::UnexpectedEof
        );
        assert_eq!(
            frame(&mut Cursor::new([2, 0, 0, 0, 9])).unwrap_err().kind(),
            ErrorKind::UnexpectedEof
        );
    }
}
