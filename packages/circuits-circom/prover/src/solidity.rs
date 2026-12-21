//! Solidity verifier generator: Groth16 on BLS12-381 through the EIP-2537 precompiles, verifying key inlined.
//!
//! Derived from nbls/src/solidity.rs (noir-groth16-bls12-381, MIT OR Apache-2.0).

use crate::groth::{CURVE, VK_FORMAT};

/// EIP-2537 G1MSM discount table for k = 1..=128 (multiplier 1000); k > 128 uses 519.
const G1_MSM_DISCOUNT: [u64; 128] = [
    1000, 949, 848, 797, 764, 750, 738, 728, 719, 712, 705, 698, 692, 687, 682, 677, 673, 669, 665, 661, 658, 654, 651,
    648, 645, 642, 640, 637, 635, 632, 630, 627, 625, 623, 621, 619, 617, 615, 613, 611, 609, 608, 606, 604, 603, 601,
    599, 598, 596, 595, 593, 592, 591, 589, 588, 586, 585, 584, 582, 581, 580, 579, 577, 576, 575, 574, 573, 572, 570,
    569, 568, 567, 566, 565, 564, 563, 562, 561, 560, 559, 558, 557, 556, 555, 554, 553, 552, 551, 550, 549, 548, 547,
    547, 546, 545, 544, 543, 542, 541, 540, 540, 539, 538, 537, 536, 536, 535, 534, 533, 532, 532, 531, 530, 529, 528,
    528, 527, 526, 525, 525, 524, 523, 522, 522, 521, 520, 520, 519,
];
const G1_MUL: u64 = 12000;
pub const G1ADD_GAS: u64 = 375;

pub fn g1_msm_gas(k: usize) -> u64 {
    let d = if k <= 128 { G1_MSM_DISCOUNT[k - 1] } else { 519 };
    k as u64 * G1_MUL * d / 1000
}

pub fn pairing_gas(pairs: u64) -> u64 {
    32600 * pairs + 37700
}

const G1_HEX: usize = 256;
const G2_HEX: usize = 512;

/// `s` is `len` lowercase hex digits, so `words` can split it into 32-byte words.
fn check_hex(s: &str, len: usize, field: &str) -> Result<(), String> {
    if s.len() != len || !s.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)) {
        return Err(format!("vk field {field} is not {len} lowercase hex digits"));
    }
    Ok(())
}

fn words(hexstr: &str) -> Vec<String> {
    assert!(hexstr.len() % 64 == 0, "hex length is not a multiple of 32 bytes");
    hexstr.as_bytes().chunks(64).map(|c| format!("0x{}", std::str::from_utf8(c).expect("ascii"))).collect()
}

fn stores(base: &str, hexstr: &str, indent: &str) -> String {
    words(hexstr)
        .iter()
        .enumerate()
        .map(|(k, w)| format!("{indent}mstore(add({base}, {:#x}), {w})", 32 * k))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Emit a verifier contract named `name` from the JSON document `groth::vk_json` writes.
pub fn verifier(vk: &serde_json::Value, name: &str) -> Result<String, String> {
    let s = |k: &str| vk[k].as_str().map(str::to_owned).ok_or(format!("vk field {k} missing"));
    let (format, curve) = (s("format")?, s("curve")?);
    if format != VK_FORMAT || curve != CURVE {
        return Err(format!("vk is {format} on {curve}, this generator takes {VK_FORMAT} on {CURVE}"));
    }
    for (k, len) in [("alpha_g1", G1_HEX), ("neg_beta_g2", G2_HEX), ("neg_gamma_g2", G2_HEX), ("neg_delta_g2", G2_HEX)] {
        check_hex(&s(k)?, len, k)?;
    }
    if s("neg_gamma_g2")? == s("neg_delta_g2")? {
        return Err("refusing a key whose gamma equals delta: a forged proof would verify".into());
    }
    let ic: Vec<String> = vk["ic"]
        .as_array()
        .ok_or("vk field ic missing")?
        .iter()
        .map(|v| v.as_str().map(str::to_owned).ok_or("ic entry is not a string".to_string()))
        .collect::<Result<_, _>>()?;
    if ic.is_empty() {
        return Err("vk has no IC points".into());
    }
    for p in &ic {
        check_hex(p, G1_HEX, "ic")?;
    }
    if vk["n_public"].as_u64() != Some(ic.len() as u64 - 1) {
        return Err(format!("vk n_public does not match its {} IC points", ic.len()));
    }
    let n = ic.len() - 1;
    let provenance = s("provenance")?;
    if !provenance.bytes().all(|c| (b' '..=b'~').contains(&c)) {
        return Err("vk provenance must be printable ASCII on one line (it lands in a Solidity comment)".into());
    }
    let mut chars = name.chars();
    let ident = chars.next().is_some_and(|c| c.is_ascii_alphabetic()) && chars.all(|c| c.is_ascii_alphanumeric() || c == '_');
    if !ident {
        return Err(format!("contract name {name:?} is not a Solidity identifier"));
    }
    let ind = "            ";
    let (alpha, nbeta, ngamma, ndelta) = (s("alpha_g1")?, s("neg_beta_g2")?, s("neg_gamma_g2")?, s("neg_delta_g2")?);
    let gas_pair = pairing_gas(4);
    // L = IC0 + sum x_i * IC_(i+1), written to `acc` (128 bytes).
    let l_block = if n == 0 {
        format!("{}\n{ind}let lok := 1", stores("acc", &ic[0], ind))
    } else {
        let msm_points: Vec<String> =
            (0..n).map(|i| stores(&format!("add(msm, {:#x})", 160 * i), &ic[i + 1], ind)).collect();
        format!(
            "{points}
{ind}for {{ let i := 0 }} lt(i, N_PUBLIC) {{ i := add(i, 1) }} {{
{ind}    mstore(add(msm, add(mul(i, 160), 128)), calldataload(add(publicInputs.offset, mul(i, 32))))
{ind}}}
{ind}let lok := staticcall({gas_msm}, 0x0c, msm, {msm_len}, acc, 128)
{ind}lok := and(lok, eq(returndatasize(), 128))
{ic0}
{ind}if lok {{
{ind}    lok := staticcall({gas_add}, 0x0b, acc, 256, acc, 128)
{ind}    lok := and(lok, eq(returndatasize(), 128))
{ind}}}",
            points = msm_points.join("\n"),
            gas_msm = g1_msm_gas(n),
            msm_len = 160 * n,
            ic0 = stores("add(acc, 128)", &ic[0], ind),
            gas_add = G1ADD_GAS,
        )
    };
    let acc_offset = if n == 0 { 0 } else { 160 * n };
    Ok(format!(
        r#"// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.25;

/// Groth16 verifier on BLS12-381 through the EIP-2537 precompiles (0x0b G1ADD, 0x0c G1MSM, 0x0f PAIRING_CHECK).
/// Generated by howl-circom-prover for one circuit; the verifying key is inlined. Key provenance: {provenance}.
/// Fails closed: a wrong proof or input length, an input at or above the scalar order, a malformed or off-subgroup
/// point (the precompiles reject it) and an absent precompile (no return data) all return false. Each precompile
/// call gets its EIP-2537 price as its gas limit, so a malformed proof burns a bounded amount of gas.
contract {name} {{
    uint256 internal constant R = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001;
    uint256 internal constant N_PUBLIC = {n};
    uint256 internal constant PROOF_BYTES = 512;

    /// @param proof A (G1, 128 bytes) || B (G2, 256 bytes) || C (G1, 128 bytes), EIP-2537 encoding.
    /// @param publicInputs the public inputs as field elements below the BLS12-381 scalar order.
    function verify(bytes calldata proof, bytes32[] calldata publicInputs) external view returns (bool ok) {{
        if (proof.length != PROOF_BYTES || publicInputs.length != N_PUBLIC) return false;
        for (uint256 i = 0; i < N_PUBLIC; ++i) {{
            if (uint256(publicInputs[i]) >= R) return false;
        }}
        assembly ("memory-safe") {{
            let msm := mload(0x40)
            let acc := add(msm, {acc_offset})
{l_block}
            if lok {{
                let p := add(acc, 256)
                calldatacopy(p, proof.offset, 384)
{alpha_nbeta}
                mcopy(add(p, 768), acc, 128)
{ngamma_st}
                calldatacopy(add(p, 1152), add(proof.offset, 384), 128)
{ndelta_st}
                let s := staticcall({gas_pair}, 0x0f, p, 1536, 0x00, 32)
                ok := and(and(s, eq(returndatasize(), 32)), eq(mload(0x00), 1))
            }}
        }}
    }}
}}
"#,
        alpha_nbeta = stores("add(p, 384)", &format!("{alpha}{nbeta}"), "                "),
        ngamma_st = stores("add(p, 896)", &ngamma, "                "),
        ndelta_st = stores("add(p, 1280)", &ndelta, "                "),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_vk_document_of_another_format_or_curve_is_refused() {
        let (g1, g2, delta) = ("0".repeat(G1_HEX), "0".repeat(G2_HEX), "1".repeat(G2_HEX));
        let vk = |format: &str, curve: &str| {
            serde_json::json!({"format": format, "curve": curve, "provenance": "test", "n_public": 0, "alpha_g1": g1,
                "neg_beta_g2": g2, "neg_gamma_g2": g2, "neg_delta_g2": delta, "ic": [g1]})
        };
        assert!(verifier(&vk("howl-groth16-vk-v1", "BLS12-381"), "V").is_ok());
        assert!(verifier(&vk("nbls-groth16-vk-v1", "BLS12-381"), "V").is_err(), "format");
        assert!(verifier(&vk("howl-groth16-vk-v1", "BN254"), "V").is_err(), "curve");
    }
}
