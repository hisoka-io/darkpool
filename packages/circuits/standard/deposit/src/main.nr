mod tests;

use ::shared::{grumpkin, keys, mint};
use ::shared::note::Note;
use std::embedded_curve_ops::EmbeddedCurvePoint;

// No spend authority: anyone may deposit to themselves. The owner hash binds the NK.x word compliance reads.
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
) -> pub (Field, Field, Field, Field, [Field; 5]) {
    let _ = bound_params_hash;
    let compliance_pk = EmbeddedCurvePoint { x: compliance_pubkey_x, y: compliance_pubkey_y };
    grumpkin::assert_valid_point(compliance_pk, "compliance key not on Grumpkin");
    grumpkin::assert_valid_point(nk_pub, "nullifier key not on Grumpkin");
    assert(
        note.owner == keys::address_owner(is_account, ak, handle, nk_pub.x, owner_tag),
        "deposit owner does not match its keys",
    );
    assert(note.parents == 0, "deposit parents must be zero");

    let minted = mint::mint_self(note, eph, compliance_pk, nk_pub.x);

    (minted.leaf, minted.eph_x, note.value as Field, note.asset_id, minted.ciphertext)
}
