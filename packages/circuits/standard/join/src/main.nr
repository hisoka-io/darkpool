mod tests;

use ::shared::{conservation, TREE_DEPTH};
use ::shared::{grumpkin, message, mint, spend};
use ::shared::note::{Note, pack_parents};
use ::shared::spend::KeystoreWitness;
use std::embedded_curve_ops::EmbeddedCurvePoint;

// Both inputs belong to one spender (one key owner, or one account under one NK_d) and one signature covers them; a
// two-key join is two joins.
fn main(
    bound_params_hash: pub Field,
    time_word: pub Field,
    ks_root: pub Field,
    hook_root: pub Field,
    compliance_pubkey_x: pub Field,
    compliance_pubkey_y: pub Field,
    ak: EmbeddedCurvePoint,
    nk: Field,
    keystore: KeystoreWitness,
    note_a: Note,
    c_mint_a: EmbeddedCurvePoint,
    index_a: Field,
    path_a: [Field; TREE_DEPTH],
    note_b: Note,
    blind_b: Field,
    c_mint_b: EmbeddedCurvePoint,
    index_b: Field,
    path_b: [Field; TREE_DEPTH],
    sig_r: EmbeddedCurvePoint,
    sig_z: Field,
    note_out: Note,
    eph_out: Field,
    blind_out: Field,
) -> pub (Field, Field, Field, Field, Field, [Field; 5]) {
    let _ = (time_word, hook_root);
    let compliance_pk = EmbeddedCurvePoint { x: compliance_pubkey_x, y: compliance_pubkey_y };
    grumpkin::assert_valid_point(compliance_pk, "compliance key not on Grumpkin");

    let spender = spend::authorize(ak, nk, keystore, ks_root, time_word);
    let (nullifier_a, root_a) =
        spend::open_input(note_a, spender.owner, nk, c_mint_a, index_a, path_a);
    let (nullifier_b, root_b) = spend::open_input(
        note_b,
        spender.self_owner(blind_b),
        nk,
        c_mint_b,
        index_b,
        path_b,
    );
    assert(root_a == root_b, "inputs must share a root");
    // Strict order pins one canonical parents packing; the inclusion proof already bound both indexes to 32 bits.
    assert((index_a as u32) < (index_b as u32), "join inputs must be strictly index-ordered");

    assert(note_b.asset_id == note_a.asset_id, "input asset mismatch");
    assert(note_out.asset_id == note_a.asset_id, "output asset mismatch");
    assert(
        note_out.owner == spender.self_owner(blind_out),
        "join output must return to the spender",
    );
    assert(
        note_out.parents == pack_parents(index_a, index_b),
        "output parents not bound to inputs",
    );
    conservation::assert_conserved([note_a.value, note_b.value], [note_out.value], 0);

    let out = mint::mint_self(note_out, eph_out, compliance_pk, spender.nk_x);

    let m = message::join(nullifier_a, nullifier_b, out.leaf, bound_params_hash);
    grumpkin::assert_schnorr(ak, sig_r, sig_z, m);

    (nullifier_a, nullifier_b, root_a, out.leaf, out.eph_x, out.ciphertext)
}
