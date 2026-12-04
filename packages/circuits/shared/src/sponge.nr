//! Poseidon2 (eprint 2023/323, t = 4, rate 3) as a sponge with a domain tag in the capacity word, after the SAFE
//! sponge API (eprint 2023/522): IV = len * 2^64 + tag. With tag = 0 it equals the vendored Poseidon2::hash.
use std::hash::poseidon2_permutation;

pub global TWO_POW_64: Field = 18446744073709551616;
global RATE: u32 = 3;

// tag MUST be below 2^64, or (len, tag) pairs can share an IV; every caller passes a constant from tags.nr.
pub fn hash<let N: u32>(tag: Field, input: [Field; N]) -> Field {
    let mut state: [Field; 4] = [0, 0, 0, (N as Field) * TWO_POW_64 + tag];
    for chunk in 0..(N / RATE) {
        for i in 0..RATE {
            state[i] += input[chunk * RATE + i];
        }
        state = poseidon2_permutation(state);
    }
    let rem = N % RATE;
    if (N == 0) | (rem != 0) {
        for j in 0..RATE {
            if j < rem {
                state[j] += input[(N / RATE) * RATE + j];
            }
        }
        state = poseidon2_permutation(state);
    }
    state[0]
}

// Keyed squeeze: S_0 = perm([cek, 0, 0, ENC]), S_(i+1) = perm(S_i), three words per block. ENC < 2^64 sits below
// every hash IV (>= 2^64), so no keystream block equals a tagged hash.
pub fn keystream<let N: u32>(cek: Field) -> [Field; N] {
    let mut state: [Field; 4] = [cek, 0, 0, crate::tags::ENC];
    let mut out: [Field; N] = [0; N];
    for i in 0..N {
        if i % RATE == 0 {
            state = poseidon2_permutation(state);
        }
        out[i] = state[i % RATE];
    }
    out
}

pub fn encrypt<let N: u32>(cek: Field, plaintext: [Field; N]) -> [Field; N] {
    let ks: [Field; N] = keystream(cek);
    let mut ct: [Field; N] = [0; N];
    for i in 0..N {
        ct[i] = plaintext[i] + ks[i];
    }
    ct
}

pub fn decrypt<let N: u32>(cek: Field, ciphertext: [Field; N]) -> [Field; N] {
    let ks: [Field; N] = keystream(cek);
    let mut pt: [Field; N] = [0; N];
    for i in 0..N {
        pt[i] = ciphertext[i] - ks[i];
    }
    pt
}

use poseidon::poseidon2::Poseidon2;

#[test]
fn tag_zero_equals_plain_poseidon2() {
    let x: [Field; 9] = [1, 2, 3, 4, 5, 6, 7, 8, 9];
    assert(hash(0, [x[0]]) == Poseidon2::hash([x[0]], 1));
    assert(hash(0, [x[0], x[1]]) == Poseidon2::hash([x[0], x[1]], 2));
    assert(hash(0, [x[0], x[1], x[2]]) == Poseidon2::hash([x[0], x[1], x[2]], 3));
    assert(hash(0, [x[0], x[1], x[2], x[3]]) == Poseidon2::hash([x[0], x[1], x[2], x[3]], 4));
    assert(hash(0, [1, 2, 3, 4, 5, 6, 7]) == Poseidon2::hash([1, 2, 3, 4, 5, 6, 7], 7));
    assert(hash(0, x) == Poseidon2::hash(x, 9));
    assert(
        hash(0, [1, 2, 3]) == 0x23864adb160dddf590f1d3303683ebcb914f828e2635f6e85a32f0a1aecd3dd8,
    );
}

#[test]
fn tags_separate_equal_inputs() {
    let a = hash(crate::tags::OWNER, [1, 2, 3]);
    let b = hash(crate::tags::NF, [1, 2, 3]);
    assert(a != b);
    assert(a != hash(0, [1, 2, 3]));
}

#[test]
fn kat_tagged_hashes() {
    assert(hash(crate::tags::OWNER, [1, 2, 3]) == KAT_OWNER_123);
    assert(hash(crate::tags::LEAF, [1, 2, 3, 4, 5, 6, 7, 8, 9]) == KAT_LEAF_1_9);
    assert(hash(crate::tags::PSI, [7]) == KAT_PSI_7);
}

#[test]
fn kat_keystream_and_roundtrip() {
    let ks: [Field; 7] = keystream(0x1234);
    assert(ks[0] == KAT_KS_0);
    assert(ks[3] == KAT_KS_3);
    assert(ks[6] == KAT_KS_6);
    let pt: [Field; 7] = [1, 2, 3, 4, 5, 6, 7];
    let ct = encrypt(0x1234, pt);
    assert(decrypt(0x1234, ct) == pt);
    assert(decrypt(0x1235, ct)[0] != 1);
}

#[test]
fn keystream_blocks_differ_from_hash_outputs() {
    let ks: [Field; 3] = keystream(7);
    assert(ks[0] != hash(crate::tags::PSI, [7]));
    assert(ks[0] != hash(0, [7]));
}

global KAT_OWNER_123: Field = 0x1d5cc9df8f0eb76dec6b4b09134ee4763273ba9ed061e80b0b363f2bd8bd8cf3;
global KAT_LEAF_1_9: Field = 0x0f3dd2e185516f9082f4ef34391f900741ad3c0c693170af1e84c767bf1f599d;
global KAT_PSI_7: Field = 0x0e4523bb805a431974862bbc93cd2e453538be7d116349742c6206cb0417e149;
global KAT_KS_0: Field = 0x14e0740d76a89a56c34ab3af4bef7aeceb4e8477daa5d4e9b0088cde22eac196;
global KAT_KS_3: Field = 0x055462a731d5ea53591229881b7ec7f1bf448912b780ac9ef8bf38b32d3ef5f1;
global KAT_KS_6: Field = 0x0ae3d11be045b97614b1b38588971dd6dca638e5639cb2fc591eaacba9a9c040;
