mod tests;

use ::shared::{conservation, TREE_DEPTH};
use ::shared::{grumpkin, keys, message, mint, spend};
use ::shared::note::{Note, pack_parents};
use std::embedded_curve_ops::EmbeddedCurvePoint;

fn main(
    bound_params_hash: pub Field,
    time_word: pub Field,
    hook_root: pub Field,
    compliance_pubkey_x: pub Field,
    compliance_pubkey_y: pub Field,
    recipient: pub Field,
    withdraw_value: pub u128,
    old_note: Note,
    ak: EmbeddedCurvePoint,
    nk: Field,
    c_mint: EmbeddedCurvePoint,
    old_note_index: Field,
    old_note_path: [Field; TREE_DEPTH],
    sig_r: EmbeddedCurvePoint,
    sig_z: Field,
    change_note: Note,
    change_eph: Field,
) -> pub (Field, Field, Field, Field, Field, [Field; 5]) {
    let _ = (time_word, hook_root, recipient);
    let compliance_pk = EmbeddedCurvePoint { x: compliance_pubkey_x, y: compliance_pubkey_y };
    grumpkin::assert_valid_point(compliance_pk, "compliance key not on Grumpkin");

    let (owner, nk_x) = keys::owner_of(ak, nk);
    let (nullifier, root) =
        spend::open_input(old_note, owner, nk, c_mint, old_note_index, old_note_path);

    assert(change_note.asset_id == old_note.asset_id, "change asset mismatch");
    assert(change_note.owner == owner, "change must return to the spender");
    assert(
        change_note.parents == pack_parents(old_note_index, 0),
        "change parents not bound to input",
    );
    conservation::assert_conserved([old_note.value], [change_note.value], withdraw_value);

    let change = mint::mint_self(change_note, change_eph, compliance_pk, nk_x);

    let m = message::withdraw(
        nullifier,
        change.leaf,
        withdraw_value,
        old_note.asset_id,
        bound_params_hash,
    );
    grumpkin::assert_schnorr(ak, sig_r, sig_z, m);

    (nullifier, root, old_note.asset_id, change.leaf, change.eph_x, change.ciphertext)
}
