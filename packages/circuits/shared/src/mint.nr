//! psi == H_PSI(cek) is asserted against the leaf, so the leaf fixes the CEK and every ciphertext word.
use crate::grumpkin;
use crate::keys;
use crate::note::{assert_valid_note_type, Note, NOTE_VERSION, PARENTS_HIDDEN};
use crate::sponge;
use crate::tags;
use std::embedded_curve_ops::EmbeddedCurvePoint;

pub global SELF_WORDS: u32 = 5;
pub global PAYMENT_WORDS: u32 = 7;

pub struct SelfMint {
    pub leaf: Field,
    pub eph_x: Field,
    pub ciphertext: [Field; SELF_WORDS],
}

pub struct PaymentMint {
    pub leaf: Field,
    pub eph_x: Field,
    pub tag: Field,
    pub cek_wrap: Field,
    pub ciphertext: [Field; PAYMENT_WORDS],
}

// compliance_pk is validated once by the circuit entry point.
fn mint_common(note: Note, eph: Field, compliance_pk: EmbeddedCurvePoint) -> (Field, Field, Field) {
    assert(eph != 0, "ephemeral scalar must be non-zero");
    assert(note.note_version == NOTE_VERSION, "output note version unsupported");
    assert_valid_note_type(note.note_type);
    assert(note.conditions_hash == 0, "output rule slot must be zero");
    assert(note.owner != 0, "note owner must be non-zero");
    assert(note.c_mint_x == compliance_pk.x, "output C_mint must be the current compliance key");
    let cek = grumpkin::ecdh_x(eph, compliance_pk);
    assert(note.psi == keys::psi(cek), "psi not bound to CEK");
    let eph_x = grumpkin::fixed_base(eph).x;
    (note.leaf(), eph_x, cek)
}

fn head_words(note: Note, nk_x: Field) -> [Field; SELF_WORDS] {
    let head = note.packed_head();
    [head[0], head[1], note.conditions_hash, note.owner, nk_x]
}

// nk_x MUST be the NK.x the circuit derived for this owner: compliance computes the note's nullifier from it.
pub fn mint_self(
    note: Note,
    eph: Field,
    compliance_pk: EmbeddedCurvePoint,
    nk_x: Field,
) -> SelfMint {
    let (leaf, eph_x, cek) = mint_common(note, eph, compliance_pk);
    SelfMint { leaf, eph_x, ciphertext: sponge::encrypt(cek, head_words(note, nk_x)) }
}

// The payee's owner is recomputed from the address keys, which binds word 4 (NK.x) to the owner.
pub fn mint_payment(
    note: Note,
    eph: Field,
    compliance_pk: EmbeddedCurvePoint,
    payee_ak: EmbeddedCurvePoint,
    payee_nk_x: Field,
    payee_view: EmbeddedCurvePoint,
    memo: [Field; 2],
) -> PaymentMint {
    grumpkin::assert_valid_point(payee_ak, "payee authority key not on Grumpkin");
    grumpkin::assert_valid_point(payee_view, "payee view key not on Grumpkin");
    assert(note.owner == keys::owner(payee_ak, payee_nk_x), "payment owner is not the payee's");
    assert(note.parents == PARENTS_HIDDEN, "payment parents must be the hidden sentinel");
    let (leaf, eph_x, cek) = mint_common(note, eph, compliance_pk);
    let head = head_words(note, payee_nk_x);
    let ciphertext = sponge::encrypt(
        cek,
        [head[0], head[1], head[2], head[3], head[4], memo[0], memo[1]],
    );
    let cek_wrap = cek + sponge::hash(tags::WRAP, [grumpkin::ecdh_x(eph, payee_view)]);
    PaymentMint { leaf, eph_x, tag: payee_view.x, cek_wrap, ciphertext }
}

// The payee's side: (v * eph_pub).x is the same for either sign of eph_pub.y.
pub fn unwrap_cek(cek_wrap: Field, view_key: Field, eph_x: Field, eph_y: Field) -> Field {
    cek_wrap
        - sponge::hash(
            tags::WRAP,
            [grumpkin::ecdh_x(view_key, EmbeddedCurvePoint { x: eph_x, y: eph_y })],
        )
}

#[test(should_fail_with = "note owner must be non-zero")]
fn rejects_zero_owner() {
    let eph: Field = 0x0e0e;
    let c = grumpkin::fixed_base(0x0c0ffee);
    let note = Note {
        note_version: NOTE_VERSION,
        asset_id: 0x11234567890123456789012345678901234567890,
        note_type: 0,
        conditions_hash: 0,
        value: 100,
        owner: 0,
        psi: keys::psi(grumpkin::ecdh_x(eph, c)),
        parents: 0,
        c_mint_x: c.x,
    };
    let _ = mint_self(note, eph, c, grumpkin::fixed_base(8).x);
}
