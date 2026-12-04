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

global KAT_OWNER_123: Field = 0x2723b1593a32d96db4717f1dc00dce386bb20f0becaaa3c59d14c360663cdae3;
global KAT_LEAF_1_9: Field = 0x169bc29474b1ae36ab4361da8cd70d66d9afa93ce2466cb08685f2feac2273b1;
global KAT_PSI_7: Field = 0x20c32287e7d68992157f9888eaaed4939a6a3a2198f2bac95f5c30c04ba2837c;
global KAT_KS_0: Field = 0x01671908a114ba7271bf194d5497d4cca943db382e0e72e84e1126c9e234fccc;
global KAT_KS_3: Field = 0x2c4b555e0a7a8e2849094c3b7065387b9ae37a80772251ac41b691edc7bf1c4a;
global KAT_KS_6: Field = 0x262852c25cb1fc552aad043e1c296607b81b91a9e7f046f0aa3d1c2805bbbd68;
