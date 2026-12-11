mod tests;

use ::shared::{conservation, TREE_DEPTH};
use ::shared::{grumpkin, message, mint, spend};
use ::shared::note::{Note, pack_parents};
use ::shared::spend::KeystoreWitness;
use std::embedded_curve_ops::EmbeddedCurvePoint;

fn main(
    bound_params_hash: pub Field,
    time_word: pub Field,
    ks_root: pub Field,
    hook_root: pub Field,
    compliance_pubkey_x: pub Field,
    compliance_pubkey_y: pub Field,
    note_in: Note,
    ak: EmbeddedCurvePoint,
    nk: Field,
    owner_tag: Field,
    keystore: KeystoreWitness,
    c_mint: EmbeddedCurvePoint,
    index_in: Field,
    path_in: [Field; TREE_DEPTH],
    sig_r: EmbeddedCurvePoint,
    sig_z: Field,
    note_out_1: Note,
    eph_1: Field,
    blind_1: Field,
    note_out_2: Note,
    eph_2: Field,
    blind_2: Field,
) -> pub (Field, Field, Field, Field, [Field; 5], Field, Field, [Field; 5]) {
    let _ = (time_word, hook_root);
    let compliance_pk = EmbeddedCurvePoint { x: compliance_pubkey_x, y: compliance_pubkey_y };
    grumpkin::assert_valid_point(compliance_pk, "compliance key not on Grumpkin");

    let spender = spend::authorize(ak, nk, owner_tag, keystore, ks_root, time_word);
    let (nullifier, root) =
        spend::open_input(note_in, spender.owner, nk, c_mint, index_in, path_in);

    assert(note_out_1.asset_id == note_in.asset_id, "out1 asset mismatch");
    assert(note_out_2.asset_id == note_in.asset_id, "out2 asset mismatch");
    // psi binds the CEK, and on Grumpkin eph and q - eph share one CEK, so distinct scalars are not enough.
    assert(note_out_1.psi != note_out_2.psi, "outputs must use distinct CEKs");
    assert(
        note_out_1.owner == spender.self_owner(blind_1),
        "split outputs must return to the spender",
    );
    assert(
        note_out_2.owner == spender.self_owner(blind_2),
        "split outputs must return to the spender",
    );
    let parents = pack_parents(index_in, 0);
    assert(note_out_1.parents == parents, "out1 parents not bound to input");
    assert(note_out_2.parents == parents, "out2 parents not bound to input");
    conservation::assert_conserved([note_in.value], [note_out_1.value, note_out_2.value], 0);

    let out_1 = mint::mint_self(note_out_1, eph_1, compliance_pk, spender.nk_x);
    let out_2 = mint::mint_self(note_out_2, eph_2, compliance_pk, spender.nk_x);

    let m = message::split(nullifier, out_1.leaf, out_2.leaf, bound_params_hash);
    grumpkin::assert_schnorr(ak, sig_r, sig_z, m);

    (
        nullifier, root, out_1.leaf, out_1.eph_x, out_1.ciphertext, out_2.leaf, out_2.eph_x,
        out_2.ciphertext,
    )
}
