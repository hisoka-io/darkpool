use crate::grumpkin;
use crate::keys;
use crate::note::{NOTE_VERSION, NoteV2};
use shared::{lean_imt_inclusion_proof, TREE_DEPTH};
use std::embedded_curve_ops::EmbeddedCurvePoint;

// Opens one v2 input already shown to belong to the caller's owner: version, rule slot, C_mint binding,
// membership (the v1 tree fold, unchanged) and the nullifier. Returns (nullifier, root).
pub fn open_input(
    note: NoteV2,
    owner: Field,
    nk: Field,
    c_mint: EmbeddedCurvePoint,
    leaf_index: Field,
    path: [Field; TREE_DEPTH],
) -> (Field, Field) {
    assert(note.note_version == NOTE_VERSION, "input is not a v2 note");
    assert(note.owner == owner, "spender does not own this note");
    assert(note.conditions_hash == 0, "input carries a rule no v2 circuit enforces");
    grumpkin::assert_valid_point(c_mint, "C_mint not on Grumpkin");
    assert(c_mint.x == note.c_mint_x, "C_mint is not the key the note committed");
    let root = lean_imt_inclusion_proof(note.leaf(), leaf_index, path);
    (keys::nullifier(nk, c_mint, note.psi, leaf_index), root)
}
