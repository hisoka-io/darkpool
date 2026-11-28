// The in-circuit half of the experimental key tree (packages/wallets/src/experimental/keytree): the tagged sponge
// every derivation uses, and the per-address points a spend circuit recomputes. The tests pin the TypeScript golden
// vectors. CI runs only the TypeScript side; after changing either side run
// `packages/circuits/experimental/run-isolated.sh keytree_parity nargo test`.
use std::embedded_curve_ops::{
    embedded_curve_add, EmbeddedCurvePoint, EmbeddedCurveScalar, fixed_base_scalar_mul,
};
use std::hash::poseidon2_permutation;

global TWO_POW_64: Field = 18446744073709551616;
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

pub fn base_mul(scalar: Field) -> EmbeddedCurvePoint {
    fixed_base_scalar_mul(EmbeddedCurveScalar::from_field(scalar))
}

pub fn owner(ak: EmbeddedCurvePoint, nk_point: EmbeddedCurvePoint) -> Field {
    tagged_hash(OWNER, [ak.x, ak.y, nk_point.x])
}

// The version 2 keystream (S_0 = perm([cek, 0, 0, ENC])) and a variant that also absorbs the note's leaf commitment,
// so two notes that share a CEK share a keystream only if they share every field the leaf commits to (the memo
// words are outside it). Both exist here only to price the variant with `bb gates`.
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

global LANE: Field = 0x1a4e5c0ffee0000000000000000000000000000000000000000000000000d00d;

#[test]
fn account_secrets_match_typescript() {
    let root = tagged_hash(ACCOUNT, [SK_ROOT, 0]);
    assert(
        tagged_hash(ASK, [root])
            == 0x1332b9371f7a94e4b8cd3799dc4a669971f79f77fd1b7dbb3ddd65e6431c901d,
    );
    assert(
        tagged_hash(NK, [root])
            == 0x1484382dd5c7e7d0ea79458499a85626aa6e53c898858c07567e5d032c8c02bb,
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
    let nk = tagged_hash(NK, [root]);
    let v = tagged_hash(IVK, [root]);
    let dk = tagged_hash(DK, [root]);
    let ra = tagged_hash(DIV_AK, [dk, 0]);
    let rn = tagged_hash(DIV_NK, [dk, 0]);
    let rv = tagged_hash(DIV_V, [dk, 0]);
    assert(rn == 0x1182c3cf81a4ffcff993e233de1d92fcb5287184ba22831e0383c2f7ed5989c1);

    let ak_d = embedded_curve_add(base_mul(ask), base_mul(ra));
    let nk_server = embedded_curve_add(base_mul(nk), base_mul(rn));
    let v_d = embedded_curve_add(base_mul(v), base_mul(rv));
    let nk_d = 0x2606fbfd576ce7a0e40d27b877c5e9235f96c54d52a80f255a021ffb19e58c7c;
    assert(nk + rn == nk_d);
    assert(base_mul(nk_d) == nk_server);
    assert(base_mul(nk_d - 1) != nk_server);

    assert(ak_d.x == 0x280e617a621f91ba824860a1ded84f05e234ed6b8d252251a4cf9363ae895d0e);
    assert(ak_d.y == 0x20332156d5b369e9c72a1cdbde6a3ba70d0ca64d751895307bb9d54ae60ecc8d);
    assert(nk_server.x == 0x0a41e1a912c15a3795cf99867caf04a4033a84aaa391196f94091384f63e1856);
    assert(nk_server.y == 0x0412f68c611f28de1471bd690d3c798d1d4d2f504215b95fad833e165d603839);
    assert(v_d.x == 0x08fb82833560ecf641a31eac118eaa322c24973f56f8aef3961414a4b6fd8f0f);
    assert(v_d.y == 0x17e4a02262e495d4205135a4f9ae63e50c067f8e2c964a66e0da1999d183bb9d);
    assert(
        owner(ak_d, nk_server)
            == 0x273f284012ccfbbebfea8f609ed90006cce23cb63984f5fd77450f56310ed953,
    );
    assert(
        tagged_hash(PAY_TAG, [v_d.x, 0, 0])
            == 0x28944fbfbb061c553d0f4633956405931f98fb8e76d769947207a0dd8118f05a,
    );
    assert(
        tagged_hash(PAY_TAG, [v_d.x, LANE, 0])
            == 0x28fb2f82ddc0c6ec36e82cd8ad0398ddf28d6d27320a0defa588e4020721e499,
    );
    assert(
        tagged_hash(PAY_TAG, [v_d.x, LANE, 1])
            == 0x2eff3cdaa18636768a0d1739d9068ddd8398eaa072e94f6d684c7669a66fa1ed,
    );
}

// Address 1 is a case where nk + rn_1 >= Q: the wallet's witness (nk + rn_1) mod Q opens the address server's point,
// while the field sum (reduced mod P) misses it.
#[test]
fn wrapped_nullifier_key_is_reduced_mod_q() {
    let root = tagged_hash(ACCOUNT, [SK_ROOT, 0]);
    let ask = tagged_hash(ASK, [root]);
    let nk = tagged_hash(NK, [root]);
    let dk = tagged_hash(DK, [root]);
    let ra = tagged_hash(DIV_AK, [dk, 1]);
    let rn = tagged_hash(DIV_NK, [dk, 1]);
    let nk_server = embedded_curve_add(base_mul(nk), base_mul(rn));
    let witness = 0x0fcd561afdb36d2cac2502b1b2cceaab3a306c76c8036d4392111e0e664864d6;
    assert(base_mul(witness) == nk_server);
    assert(base_mul(nk + rn).x != nk_server.x);
    let ak_d = embedded_curve_add(base_mul(ask), base_mul(ra));
    assert(
        owner(ak_d, base_mul(witness))
            == 0x1c6bf917fc1a5153a006652eca2e09857f262fba374eaf3e22cf3dcfde700f23,
    );
}

// The scalar s = P + 5 lies in [P, Q) and no field element holds it; the wallet proves Q - s, whose point is -(s * G):
// the same x (all that owner and nullifier read) and the negated y.
#[test]
fn a_scalar_above_p_is_proven_by_its_negation() {
    let point = base_mul(0x6f4d8248eeb859fbf83e9682e87cfd41);
    assert(point.x == 0x235187d241ab391621b5799886e79f2f59515df8acddc48304122d06b8e4dd51);
    assert(point.y + 0x20b2c30ea3903c9025f8deea4fba0ff2cf287dca962e0106030ae2d5875f5a97 == 0);
}
