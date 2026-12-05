// psi-cek forgery (TEST-ONLY; not a production circuit). Every mint binds psi to the CEK the compliance key derives,
// cek = (eph * C_mint).x. Without that binding a minter publishes eph_pub for one ephemeral while psi comes from
// another: the compliance key recovers the honest CEK, derives a different psi, and can neither rebuild the leaf nor
// compute the note's nullifier, while the owner still spends it. `main` is the production self mint with that one
// binding removed (check-ablation.sh pins the difference).
use shared::{grumpkin, keys, sponge, tags};
use shared::note::{assert_valid_note_type, Note, NOTE_VERSION};
use std::embedded_curve_ops::EmbeddedCurvePoint;

mod tests;

// The production mint checks (shared mint.nr mint_checks) without the psi binding.
pub fn mint_checks_without_psi_binding(
    note: Note,
    eph: Field,
    compliance_pk: EmbeddedCurvePoint,
) -> (Field, Field) {
    assert(eph != 0, "ephemeral scalar must be non-zero");
    assert(note.note_version == NOTE_VERSION, "output note version unsupported");
    assert_valid_note_type(note.note_type);
    assert(note.conditions_hash == 0, "output rule slot must be zero");
    assert(note.owner != 0, "note owner must be non-zero");
    assert(note.c_mint_x == compliance_pk.x, "output C_mint must be the current compliance key");
    let cek = grumpkin::ecdh_x(eph, compliance_pk);
    let eph_x = grumpkin::fixed_base(eph).x;
    (eph_x, cek)
}

// The ablated self mint: (leaf, eph_x, ciphertext) as the production mint_self publishes them.
fn main(
    note: Note,
    eph: Field,
    compliance_pk: EmbeddedCurvePoint,
    nk_x: Field,
) -> pub (Field, Field, [Field; 5]) {
    grumpkin::assert_valid_point(compliance_pk, "compliance key not on Grumpkin");
    let (eph_x, cek) = mint_checks_without_psi_binding(note, eph, compliance_pk);
    let leaf = note.leaf();
    let head = note.packed_head();
    let words = [head[0], head[1], note.conditions_hash, note.owner, nk_x];
    (leaf, eph_x, sponge::encrypt(tags::ENC, cek, leaf, words))
}

pub fn honest_psi(eph: Field, compliance_pk: EmbeddedCurvePoint) -> Field {
    keys::psi(grumpkin::ecdh_x(eph, compliance_pk))
}
