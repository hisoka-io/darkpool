mod tests;

use ::kage_lib::INTENT_OUT_LEN;
use ::shared::note::Note;
use ::shared::spend::KeystoreWitness;
use ::shared::TREE_DEPTH;
use std::embedded_curve_ops::EmbeddedCurvePoint;

// The public inputs are the spend statement prefix followed by the returned words; swap_settle verifies them as one
// vector of kage_lib::INTENT_PI_LEN words in that order.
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
    give_value: u128,
    change_note: Note,
    change_eph: Field,
    change_blind: Field,
    received_note: Note,
    received_eph: Field,
    received_blind: Field,
) -> pub [Field; INTENT_OUT_LEN] {
    let _ = hook_root;
    kage_lib::intent(
        bound_params_hash,
        time_word,
        ks_root,
        EmbeddedCurvePoint { x: compliance_pubkey_x, y: compliance_pubkey_y },
        note_in,
        ak,
        nk,
        owner_tag,
        keystore,
        c_mint,
        index_in,
        path_in,
        sig_r,
        sig_z,
        give_value,
        change_note,
        change_eph,
        change_blind,
        received_note,
        received_eph,
        received_blind,
    )
}
