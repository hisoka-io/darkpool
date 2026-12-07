use crate::main;
use ::fixtures::{SwapSide, TAKER_BOUND, TAKER_NONCE};
use ::kage_lib::{INTENT_OUT_LEN, INTENT_PI_LEN, PREFIX_LEN};
use ::shared::{grumpkin, message};

fn signed() -> SwapSide {
    let t = fixtures::swap_taker();
    let m = message::swap_intent(
        fixtures::swap_nullifier(t),
        t.out_a.leaf(),
        t.out_b.leaf(),
        TAKER_BOUND,
    );
    fixtures::swap_sign_unit(t, m, TAKER_NONCE)
}

fn run(t: SwapSide, hook_root: Field) -> [Field; INTENT_OUT_LEN] {
    let c = fixtures::compliance_pk();
    main(
        TAKER_BOUND,
        fixtures::TIME_WORD,
        fixtures::ks_root(),
        hook_root,
        c.x,
        c.y,
        t.note_in,
        t.ak,
        t.nk,
        t.ks,
        c,
        t.index,
        t.path,
        t.r,
        t.z,
        60,
        t.out_a,
        t.eph_a,
        t.blind_a,
        t.out_b,
        t.eph_b,
        t.blind_b,
    )
}

// The swap vectors the prover's witness builder reproduces word for word (prover kage tests).
#[test]
fn kat_swap_intent() {
    let t = signed();
    let out = run(t, fixtures::HOOK_ROOT);
    assert(INTENT_PI_LEN == PREFIX_LEN + INTENT_OUT_LEN);
    assert(out[0] == fixtures::swap_nullifier(t));
    assert(out[0] == KAT_NF);
    assert(out[1] == KAT_ROOT);
    assert(out[2] == fixtures::ASSET);
    assert(out[3] == fixtures::SWAP_WANT);
    assert(out[4] == 60);
    assert(out[5] == 50);
    assert(out[6] == KAT_CHANGE_LEAF);
    assert(out[7] == grumpkin::fixed_base(t.eph_a).x);
    assert(out[8] == KAT_CHANGE_CT_0);
    assert(out[13] == KAT_RECEIVED_LEAF);
    assert(out[14] == grumpkin::fixed_base(t.eph_b).x);
    assert(out[15] == KAT_RECEIVED_CT_0);
}

// The hook root is a context word the pool checks; the intent proves the same statement under any value.
#[test]
fn the_hook_root_is_carried_not_read() {
    assert(run(signed(), fixtures::HOOK_ROOT) == run(signed(), 0x40c));
}

#[test(should_fail_with = "spend signature invalid")]
fn rejects_a_signature_under_another_bound() {
    let t = fixtures::swap_taker();
    let m = message::swap_intent(
        fixtures::swap_nullifier(t),
        t.out_a.leaf(),
        t.out_b.leaf(),
        TAKER_BOUND + 1,
    );
    let _ = run(
        fixtures::swap_sign_unit(t, m, TAKER_NONCE),
        fixtures::HOOK_ROOT,
    );
}

global KAT_NF: Field = 0x03f3c44a2b70b4e554157c4098e0ff5b01c90d76d61826adec6ba5a6def561c6;
global KAT_ROOT: Field = 0x245f96b774e01bb526f16955f17b96385e41b1bf7ee16872820a5023b27b0bb2;
global KAT_CHANGE_LEAF: Field = 0x261869e1242a78f9ddfc4a2e3efbc8f35f62dd5afe30bf963eb688ba63d65c17;
global KAT_CHANGE_CT_0: Field = 0x02faeada92967fccd1108c3cc86945f489fb57ab3fc24ba15f857f1eb875dc42;
global KAT_RECEIVED_LEAF: Field =
    0x0b5f5fdba7d45f02730a627a0a1ba85ba3d568e85b76e0fd952cdb50bce16ba2;
global KAT_RECEIVED_CT_0: Field =
    0x2ecff8b32961f912986263a822138f3586a47326c06dced68b07a2c04e45b1d8;
