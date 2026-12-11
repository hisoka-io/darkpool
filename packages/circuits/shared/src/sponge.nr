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

// hash(tag_a, a) when pick_b is false, else hash(tag_b, b), for one permutation: each is a single block, so selecting
// the block and its IV selects the hash.
pub fn hash_3_or_3(
    pick_b: bool,
    tag_a: Field,
    a: [Field; 3],
    tag_b: Field,
    b: [Field; 3],
) -> Field {
    let state = if pick_b {
        [b[0], b[1], b[2], 3 * TWO_POW_64 + tag_b]
    } else {
        [a[0], a[1], a[2], 3 * TWO_POW_64 + tag_a]
    };
    poseidon2_permutation(state)[0]
}

// Keyed squeeze: S_0 = perm([cek, seed, 0, tag]), S_(i+1) = perm(S_i), three words per block. tag is ENC (seed = the
// note's leaf) or ENC_CORE (seed = a partial note's core). Both tags are below 2^64 and every hash IV is at least
// 2^64, so no keystream block equals a tagged hash.
pub fn keystream<let N: u32>(tag: Field, cek: Field, seed: Field) -> [Field; N] {
    let mut state: [Field; 4] = [cek, seed, 0, tag];
    let mut out: [Field; N] = [0; N];
    for i in 0..N {
        if i % RATE == 0 {
            state = poseidon2_permutation(state);
        }
        out[i] = state[i % RATE];
    }
    out
}

pub fn encrypt<let N: u32>(
    tag: Field,
    cek: Field,
    seed: Field,
    plaintext: [Field; N],
) -> [Field; N] {
    let ks: [Field; N] = keystream(tag, cek, seed);
    let mut ct: [Field; N] = [0; N];
    for i in 0..N {
        ct[i] = plaintext[i] + ks[i];
    }
    ct
}

pub fn decrypt<let N: u32>(
    tag: Field,
    cek: Field,
    seed: Field,
    ciphertext: [Field; N],
) -> [Field; N] {
    let ks: [Field; N] = keystream(tag, cek, seed);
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
fn hash_3_or_3_equals_the_hash_it_picks() {
    let a: [Field; 3] = [11, 12, 13];
    let b: [Field; 3] = [21, 22, 23];
    let ta = crate::tags::OWNER;
    let tb = crate::tags::OWNER_ACCOUNT;
    assert(hash_3_or_3(false, ta, a, tb, b) == hash(ta, a));
    assert(hash_3_or_3(true, ta, a, tb, b) == hash(tb, b));
    assert(hash_3_or_3(false, ta, a, tb, b) != hash_3_or_3(true, ta, a, tb, b));
    assert(hash_3_or_3(false, ta, a, tb, a) != hash_3_or_3(true, ta, a, tb, a));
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
    let ks: [Field; 7] = keystream(crate::tags::ENC, 0x1234, 0x5678);
    assert(ks[0] == KAT_KS_0);
    assert(ks[3] == KAT_KS_3);
    assert(ks[6] == KAT_KS_6);
    let core_ks: [Field; 7] = keystream(crate::tags::ENC_CORE, 0x1234, 0x5678);
    assert(core_ks[0] == KAT_CORE_KS_0);
    assert(core_ks[6] == KAT_CORE_KS_6);
    let pt: [Field; 7] = [1, 2, 3, 4, 5, 6, 7];
    let ct = encrypt(crate::tags::ENC, 0x1234, 0x5678, pt);
    assert(decrypt(crate::tags::ENC, 0x1234, 0x5678, ct) == pt);
    assert(decrypt(crate::tags::ENC, 0x1235, 0x5678, ct)[0] != 1);
    assert(decrypt(crate::tags::ENC, 0x1234, 0x5679, ct)[0] != 1);
    assert(decrypt(crate::tags::ENC_CORE, 0x1234, 0x5678, ct)[0] != 1);
}

// The seed and the tag each change every block: a stream never ignores the leaf or the core it is keyed by, and a
// leaf-keyed stream never equals a core-keyed one for the same words.
#[test]
fn keystream_depends_on_seed_and_tag() {
    let a: [Field; 4] = keystream(crate::tags::ENC, 5, 100);
    let b: [Field; 4] = keystream(crate::tags::ENC, 5, 101);
    let c: [Field; 4] = keystream(crate::tags::ENC_CORE, 5, 100);
    for i in 0..4 {
        assert(a[i] != b[i]);
        assert(a[i] != c[i]);
    }
}

#[test]
fn keystream_blocks_differ_from_hash_outputs() {
    let ks: [Field; 3] = keystream(crate::tags::ENC, 7, 0);
    assert(ks[0] != hash(crate::tags::PSI, [7]));
    assert(ks[0] != hash(0, [7]));
    assert(ks[0] != hash(0, [7, 0]));
}

// The wallet's 64-byte sender record (wallets note record.ts, evm NoteLib.dataHash): (s0, s1) = perm([ovk, anchor,
// out_leaf, OUT]); a record is [s0, V.x + s1] and a filler [s0, s1]. No circuit computes it; this pins the layout.
#[test]
fn sender_record_known_answer() {
    let s = poseidon2_permutation([
        0x0a0b,
        0x275061f24d636145d25ef0756a414096f5da1ec2e72f18859f8d0b1562b6d2b4,
        0x19d577e4b52c55ff4b6a781d516651e69fd8370dcbca9c505ecb53d9016e1ef8,
        crate::tags::OUT,
    ]);
    assert(s[0] == KAT_RECORD_0);
    assert(s[1] == KAT_FILLER_1);
    assert(s[1] + crate::grumpkin::fixed_base(17).x == KAT_RECORD_1);
}

global KAT_RECORD_0: Field = 0x2f53708a143c4188d3e0a0ff9d55120e0de25a48ba1557408df7d093a55406ae;
global KAT_RECORD_1: Field = 0x05d0beb4eb1a7ad5df0bab8df7ff66a7ac27763d5a7157bcb13f5abe596e0c52;
global KAT_FILLER_1: Field = 0x27ad5f3c87ce4859d40e798dca3a760d9eea0cdcdec28887c58c48f04a5419a6;
global KAT_OWNER_123: Field = 0x2723b1593a32d96db4717f1dc00dce386bb20f0becaaa3c59d14c360663cdae3;
global KAT_LEAF_1_9: Field = 0x169bc29474b1ae36ab4361da8cd70d66d9afa93ce2466cb08685f2feac2273b1;
global KAT_PSI_7: Field = 0x20c32287e7d68992157f9888eaaed4939a6a3a2198f2bac95f5c30c04ba2837c;
global KAT_KS_0: Field = 0x240839361ed919639c510b0d03079755f06e139dfb2aed736d54df85a7810961;
global KAT_KS_3: Field = 0x070cd56652aa849ad96cafbec1d0c0c3d676fd1f27a65b639101d9f92c2f1a26;
global KAT_KS_6: Field = 0x1d08578cd3fa7d8302934ca1b570e51bff62d59a9e65cf094fb54cf1eb8621bf;
global KAT_CORE_KS_0: Field = 0x29a691c705e295e590eabb4402064fafbf63574d3e482d4c8cdae5602780a79f;
global KAT_CORE_KS_6: Field = 0x0978953440adfa11f8076a4f35d2374c8dcb9daf8203f1f64870e45f8a35f4e1;
