mod tests;

use ::shared::{grumpkin, keys, mint};
use ::shared::note::Note;
use std::embedded_curve_ops::EmbeddedCurvePoint;

// A public payer's partial note, proven by its owner like a deposit: the core and its compliance ciphertext with
// asset and value at zero. The pool takes the asset and value it measures from the payer, computes the leaf
// (NoteLib.noteLeaf) and completes the ciphertext (NoteLib.completeCiphertextHead). No signature, as for a deposit:
// the owner's keys are public, so anyone can prove a core for them, but only under an ephemeral the owner's wallet
// never derives, so a payer pays only a core its payee handed it.
fn main(
    bound_params_hash: pub Field,
    compliance_pubkey_x: pub Field,
    compliance_pubkey_y: pub Field,
    note: Note,
    is_account: bool,
    ak: EmbeddedCurvePoint,
    handle: Field,
    nk_pub: EmbeddedCurvePoint,
    owner_tag: Field,
    eph: Field,
) -> pub (Field, Field, [Field; 5]) {
    let _ = bound_params_hash;
    let compliance_pk = EmbeddedCurvePoint { x: compliance_pubkey_x, y: compliance_pubkey_y };
    grumpkin::assert_valid_point(compliance_pk, "compliance key not on Grumpkin");
    grumpkin::assert_valid_point(nk_pub, "nullifier key not on Grumpkin");
    assert(
        note.owner == keys::address_owner(is_account, ak, handle, nk_pub.x, owner_tag),
        "posting owner does not match its keys",
    );
    assert(note.parents == 0, "posting parents must be zero");

    let posted = mint::mint_partial(note, eph, compliance_pk, nk_pub.x);

    (posted.core, posted.eph_x, posted.ciphertext)
}
