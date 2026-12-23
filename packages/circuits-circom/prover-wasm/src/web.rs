//! JavaScript interface. Call it from a worker: with threads the calling thread sleeps while the pool works, which a
//! page's main thread may not do.

use crate::{bundle, prove, verify};
use ark_bls12_381::Bls12_381;
use ark_groth16::VerifyingKey;
use wasm_bindgen::prelude::*;

#[cfg(feature = "threads")]
pub use wasm_bindgen_rayon::init_thread_pool;

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(js_namespace = performance, js_name = now)]
    fn now() -> f64;
}

fn js(e: String) -> JsError {
    JsError::new(&e)
}

fn timings_object(timings: &bundle::Timings) -> Result<js_sys::Object, JsValue> {
    let out = js_sys::Object::new();
    for (name, ms) in timings {
        js_sys::Reflect::set(&out, &JsValue::from_str(name), &JsValue::from_f64(*ms))?;
    }
    Ok(out)
}

/// Threads that share the work: the size of the pool `initThreadPool` started, 1 without one.
#[wasm_bindgen(js_name = threadCount)]
pub fn thread_count() -> usize {
    rayon::current_num_threads()
}

#[wasm_bindgen]
pub struct Prover {
    key: bundle::Bundle,
    load_timings: bundle::Timings,
}

#[wasm_bindgen]
impl Prover {
    /// Reads a key bundle; `sha256` is the hex digest the application pins for it.
    #[wasm_bindgen(constructor)]
    pub fn new(bundle_bytes: &[u8], sha256: &str) -> Result<Prover, JsError> {
        let (key, load_timings) = bundle::decode(bundle_bytes, sha256, &now).map_err(js)?;
        Ok(Prover { key, load_timings })
    }

    #[wasm_bindgen(getter, js_name = loadTimings)]
    pub fn load_timings(&self) -> Result<js_sys::Object, JsValue> {
        timings_object(&self.load_timings)
    }

    #[wasm_bindgen(getter)]
    pub fn constraints(&self) -> usize {
        self.key.n_constraints
    }

    /// Proves the witness in a circom `.wtns` file and fills the caller's array with zeros.
    pub fn prove(&self, wtns: &mut [u8]) -> Result<ProofWithPublics, JsError> {
        let p = prove::prove(&self.key, wtns, &now).map_err(js)?;
        Ok(ProofWithPublics {
            proof: p.proof_bytes().map_err(js)?,
            publics: p.public_bytes().map_err(js)?,
            timings: p.timings,
        })
    }
}

#[wasm_bindgen]
pub struct ProofWithPublics {
    proof: Vec<u8>,
    publics: Vec<u8>,
    timings: bundle::Timings,
}

#[wasm_bindgen]
impl ProofWithPublics {
    /// 512 bytes: A (G1) || B (G2) || C (G1) in the EIP-2537 encoding.
    #[wasm_bindgen(getter)]
    pub fn proof(&self) -> Vec<u8> {
        self.proof.clone()
    }

    /// The public words, 32 bytes big-endian each.
    #[wasm_bindgen(getter, js_name = publicWords)]
    pub fn public_words(&self) -> Vec<u8> {
        self.publics.clone()
    }

    #[wasm_bindgen(getter)]
    pub fn timings(&self) -> Result<js_sys::Object, JsValue> {
        timings_object(&self.timings)
    }
}

/// Checks proofs of one circuit as its verifier contract does.
#[wasm_bindgen]
pub struct Verifier {
    vk: VerifyingKey<Bls12_381>,
}

#[wasm_bindgen]
impl Verifier {
    /// Reads a `vk.bin`; `sha256` is the hex digest the application pins for it.
    #[wasm_bindgen(constructor)]
    pub fn new(vk_bytes: &[u8], sha256: &str) -> Result<Verifier, JsError> {
        Ok(Verifier { vk: verify::decode_vk(vk_bytes, sha256).map_err(js)? })
    }

    #[wasm_bindgen(getter, js_name = publicWords)]
    pub fn public_words(&self) -> usize {
        self.vk.gamma_abc_g1.len() - 1
    }

    /// `proof` is the 512-byte calldata, `public_words` 32 bytes big-endian each. False when the pairing check
    /// refuses; an error when the bytes are no proof at all.
    pub fn verify(&self, proof: &[u8], public_words: &[u8]) -> Result<bool, JsError> {
        verify::verify(&self.vk, proof, public_words).map_err(js)
    }
}
