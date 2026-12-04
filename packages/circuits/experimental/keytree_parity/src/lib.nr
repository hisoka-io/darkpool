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
pub global ACCOUNT: Field = 0x26ca3e6f383e2003;
pub global ASK: Field = 0xf2a17de18ba53596;
pub global NK: Field = 0xbc1e99fe742e615e;
pub global IVK: Field = 0xf056c823a014ea65;
pub global DK: Field = 0x4c9ac68515aa89b3;
pub global DIV_AK: Field = 0x65c1ad176933e1d2;
pub global DIV_NK: Field = 0x5bb2b659c72c748a;
pub global DIV_V: Field = 0x5496670f470f29c4;
pub global PAY_TAG: Field = 0x5c0717178328bf30;
pub global OWNER: Field = 0x665812e0bacdba9a;

// Poseidon2 (eprint 2023/323, t = 4, rate 3) with the domain tag in the capacity word (SAFE, eprint 2023/522):
// IV = len * 2^64 + tag. The note format's sponge, restated so this crate builds on its own.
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

// The note keystream (S_0 = perm([cek, 0, 0, ENC])) and a variant that also absorbs the note's leaf commitment,
// so two notes that share a CEK share a keystream only if they share every field the leaf commits to (the memo
// words are outside it). Both exist here only to price the variant with `bb gates`.
global ENC: Field = 0x92ce6d9c6c1cfd4a;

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
            == 0x076a61387fbc165515d35f6f177f16c98b0c4d07e3ea04a5c19a6be279d761f9,
    );
    assert(
        tagged_hash(NK, [root])
            == 0x14ab938bd709b91cbb068e5f427788c5ca8e0dd43b477ac201777f751ac13a1f,
    );
    assert(
        tagged_hash(IVK, [root])
            == 0x151bccb9eedb051d15e441a5296dc775e8bdd33a7163daafe410a64d30a2323b,
    );
    assert(
        tagged_hash(DK, [root])
            == 0x10c8a347a365d6694df7979bf2043e41b5da4cc0c0e515f454067b661e205044,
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
    assert(rn == 0x1a05d0084f86615deb400192dde59ad8975be963332e52815024169b422c3e84);

    let ak_d = embedded_curve_add(base_mul(ask), base_mul(ra));
    let nk_server = embedded_curve_add(base_mul(nk), base_mul(rn));
    let v_d = embedded_curve_add(base_mul(v), base_mul(rv));
    let nk_d = 0x2eb1639426901a7aa6468ff2205d239e61e9f7376e75cd43519b96105ced78a3;
    assert(nk + rn == nk_d);
    assert(base_mul(nk_d) == nk_server);
    assert(base_mul(nk_d - 1) != nk_server);

    assert(ak_d.x == 0x22024684cd32c8d9bd2be411494992fdce1e6913676e40eef1e93b1e73e226ac);
    assert(ak_d.y == 0x253038e8d37eaa67a457868ef0304c8880aa2cf9cf28257bbc6c5303647c170d);
    assert(nk_server.x == 0x17f8cce36c9fedef79beb1f7f7648bf4186a75ce54f7d26a7d3b37c2e6a67ae1);
    assert(nk_server.y == 0x111d459aedaa8fa56ecb98936e843d23ca0ffd5bef09297110eea58e7a97dec7);
    assert(v_d.x == 0x0907c93548ed54ec82ea512e005fe72c7929198936c5e8e648fa430263102e86);
    assert(v_d.y == 0x09a052316e9e6ba5f6c39ab02a29d6f33232aa2bd56b3c4053d2f1fe6209bbe6);
    assert(
        owner(ak_d, nk_server)
            == 0x03e9e07cb0755fc30813d45cf36912a706e9205f94743f342f1931bba1729b20,
    );
    assert(
        tagged_hash(PAY_TAG, [v_d.x, 0, 0])
            == 0x257a80312b12f330da4f0719f25678f61e8e995f4b136c94367ad2763a5641b2,
    );
    assert(
        tagged_hash(PAY_TAG, [v_d.x, LANE, 0])
            == 0x21ba2862eb8b395a8b9a943e976082f9cf342ad5f79f309e2cdf56b37692fd62,
    );
    assert(
        tagged_hash(PAY_TAG, [v_d.x, LANE, 1])
            == 0x117cc536d0757b6103c7f23882f1187bd3578acb127d5d5755906273b47dc87c,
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
    let witness = 0x11df38ef271bcab2204631643a6926a0fc0e1a1f0a7cfc0a250098f8fb76961d;
    assert(base_mul(witness) == nk_server);
    assert(base_mul(nk + rn).x != nk_server.x);
    let ak_d = embedded_curve_add(base_mul(ask), base_mul(ra));
    assert(
        owner(ak_d, base_mul(witness))
            == 0x022e6fa659ae81ce7f1ac13dd6dad790f50e58e494979df871b4e1dcaf7fe52e,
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
