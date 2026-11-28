// The in-circuit half of the experimental key tree (packages/wallets/src/experimental/keytree): the tagged sponge
// every derivation uses, and the per-address points a spend circuit recomputes. The tests pin the TypeScript golden
// vectors, so a drift on either side fails both suites.
use std::embedded_curve_ops::{
    embedded_curve_add, EmbeddedCurvePoint, EmbeddedCurveScalar, fixed_base_scalar_mul,
};
use std::hash::poseidon2_permutation;

global TWO_POW_64: Field = 18446744073709551616;
global TWO_POW_252: Field = 0x1000000000000000000000000000000000000000000000000000000000000000;
global RATE: u32 = 3;

// Tags: the top 8 bytes of keccak256(label).
pub global ACCOUNT: Field = 0x705b90c20ddaaa16;
pub global ASK: Field = 0x570d3cdfb60e10e1;
pub global NK: Field = 0xb3e63b4a461d509a;
pub global IVK: Field = 0x5be9160fecb639e6;
pub global DK: Field = 0xc05be9d8f821434c;
pub global DIV_AK: Field = 0xeeff102ba0cc898d;
pub global DIV_NK: Field = 0x82a20e5edd104116;
pub global DIV_V: Field = 0x8a9b17c9f0f499dc;
pub global PAY_TAG: Field = 0xd4fe6702de932482;
pub global OWNER: Field = 0x4d3bcac56a0adbe2;

// Poseidon2 (eprint 2023/323, t = 4, rate 3) with the domain tag in the capacity word (SAFE, eprint 2023/522):
// IV = len * 2^64 + tag. The version 2 note format's sponge, restated so this crate builds on its own.
pub fn tagged_hash<let N: u32>(tag: Field, input: [Field; N]) -> Field {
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

// A tweakable scalar: the candidate is accepted below 3 * 2^252 and reduced mod 2^252, as the wallet does.
pub fn tweakable(candidate: Field) -> Field {
    assert(candidate.lt(3 * TWO_POW_252), "candidate rejected; the wallet takes the next attempt");
    let mut x = candidate;
    if !x.lt(TWO_POW_252) {
        x -= TWO_POW_252;
    }
    if !x.lt(TWO_POW_252) {
        x -= TWO_POW_252;
    }
    x
}

pub fn base_mul(scalar: Field) -> EmbeddedCurvePoint {
    fixed_base_scalar_mul(EmbeddedCurveScalar::from_field(scalar))
}

pub fn owner(ak: EmbeddedCurvePoint, nk_point: EmbeddedCurvePoint) -> Field {
    tagged_hash(OWNER, [ak.x, ak.y, nk_point.x])
}

// The version 2 keystream (S_0 = perm([cek, 0, 0, ENC])) and a variant that also absorbs the note's leaf, so two
// notes that share a CEK never share a keystream unless they share every plaintext field (deterministic encryption
// in the SIV sense, RFC 5297). Both exist here only to price the variant with `bb gates`.
global ENC: Field = 0x88d76369f45c8f3c;

pub fn keystream<let N: u32>(cek: Field) -> [Field; N] {
    keystream_from([cek, 0, 0, ENC])
}

pub fn keystream_leaf_keyed<let N: u32>(cek: Field, leaf: Field) -> [Field; N] {
    keystream_from([cek, leaf, 0, ENC])
}

fn keystream_from<let N: u32>(initial: [Field; 4]) -> [Field; N] {
    let mut state = initial;
    let mut out: [Field; N] = [0; N];
    for i in 0..N {
        if i % RATE == 0 {
            state = poseidon2_permutation(state);
        }
        out[i] = state[i % RATE];
    }
    out
}

global SK_ROOT: Field = 0x0b1e55ed5eed0f4a110001c0ffee000000000000000000000000000000000001;

#[test]
fn leaf_keyed_stream_differs_only_when_the_leaf_does() {
    let a: [Field; 7] = keystream_leaf_keyed(5, 100);
    let b: [Field; 7] = keystream_leaf_keyed(5, 101);
    let plain: [Field; 7] = keystream(5);
    assert(a != b);
    assert(a != plain);
    assert(keystream_leaf_keyed::<7>(5, 0) == plain);
}

#[test]
fn tag_zero_is_plain_poseidon2() {
    assert(
        tagged_hash(0, [1, 2, 3])
            == 0x23864adb160dddf590f1d3303683ebcb914f828e2635f6e85a32f0a1aecd3dd8,
    );
}

#[test]
fn account_secrets_match_typescript() {
    let root = tagged_hash(ACCOUNT, [SK_ROOT, 0]);
    assert(
        tagged_hash(ASK, [root])
            == 0x1332b9371f7a94e4b8cd3799dc4a669971f79f77fd1b7dbb3ddd65e6431c901d,
    );
    assert(
        tweakable(tagged_hash(NK, [root, 0]))
            == 0x0c55358fa3696106b1a05d5edfbd553e349fe092070078b6e9fde60d785aae03,
    );
    assert(
        tagged_hash(IVK, [root])
            == 0x143f7cbf4481139c3298f1db7817727ecd21ab374adfa2217df57f11ed352ff0,
    );
    assert(
        tagged_hash(DK, [root])
            == 0x2104de1d5bf6f50716f3099c316dfa8c4e156ff05b2962b4d1ad4464dd57934b,
    );
}

#[test]
fn address_points_match_typescript_and_the_circuit_derivation() {
    let root = tagged_hash(ACCOUNT, [SK_ROOT, 0]);
    let ask = tagged_hash(ASK, [root]);
    let nk = tweakable(tagged_hash(NK, [root, 0]));
    let v = tagged_hash(IVK, [root]);
    let dk = tagged_hash(DK, [root]);
    let ra = tagged_hash(DIV_AK, [dk, 0]);
    let rn = tweakable(tagged_hash(DIV_NK, [dk, 0, 0]));
    let rv = tagged_hash(DIV_V, [dk, 0]);
    assert(rn == 0x0fe3abf00d5be8a9cd2b6ca7a9e43199e7152368f8983787371cbefa83588465);

    let ak_d = embedded_curve_add(base_mul(ask), base_mul(ra));
    let nk_server = embedded_curve_add(base_mul(nk), base_mul(rn));
    let v_d = embedded_curve_add(base_mul(v), base_mul(rv));
    let nk_d = nk + rn;
    assert(nk_d == 0x1c38e17fb0c549b07ecbca0689a186d81bb503faff98b03e211aa507fbb33268);
    assert(base_mul(nk_d) == nk_server);
    assert(base_mul(nk_d - 1) != nk_server);

    assert(ak_d.x == 0x280e617a621f91ba824860a1ded84f05e234ed6b8d252251a4cf9363ae895d0e);
    assert(ak_d.y == 0x20332156d5b369e9c72a1cdbde6a3ba70d0ca64d751895307bb9d54ae60ecc8d);
    assert(nk_server.x == 0x04ea91713863ff43c2f06e9f4f56f4b398dc6458303d4176341b1a361cdab0b7);
    assert(nk_server.y == 0x17cd52d1e914c1386f672d3f60ba0a05db3175e4a69b6b91aad56ef374cf4851);
    assert(v_d.x == 0x08fb82833560ecf641a31eac118eaa322c24973f56f8aef3961414a4b6fd8f0f);
    assert(v_d.y == 0x17e4a02262e495d4205135a4f9ae63e50c067f8e2c964a66e0da1999d183bb9d);
    assert(
        owner(ak_d, nk_server)
            == 0x01002ba7e4ece71e06db9e4e4ddd4b6951d150f828db9f5de6adf57f9e9ea800,
    );
    assert(
        tagged_hash(PAY_TAG, [v_d.x, 0])
            == 0x07b3fa2ba4b268dbb150ab03b2a98e0add88ba9b17397c3c7e55eab4d135ea5d,
    );
    assert(
        tagged_hash(PAY_TAG, [v_d.x, 1])
            == 0x00221bdf0a6c0790f8c8c9d0d91a9e6bd8a1159014a7b167bd03b2134787b62e,
    );
}
