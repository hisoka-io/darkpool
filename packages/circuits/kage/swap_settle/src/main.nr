mod tests;

use ::kage_lib::{
    FeeLeg, INTENT_PI_LEN, INTENT_PROOF_LEN, INTENT_VK_HASH, INTENT_VK_LEN, PROOF_TYPE,
    SETTLE_OUT_LEN,
};
use ::shared::note::Note;
use ::shared::spend::KeystoreWitness;
use ::shared::TREE_DEPTH;
use std::embedded_curve_ops::EmbeddedCurvePoint;

// The maker's own spend statement prefix, then the returned words (kage_lib::settle).
fn main(
    bound_params_hash: pub Field,
    time_word: pub Field,
    ks_root: pub Field,
    hook_root: pub Field,
    compliance_pubkey_x: pub Field,
    compliance_pubkey_y: pub Field,
    verification_key: [Field; INTENT_VK_LEN],
    intent_proof: [Field; INTENT_PROOF_LEN],
    intent_public_inputs: [Field; INTENT_PI_LEN],
    taker_min_return: u128,
    taker_salt: Field,
    taker_fee: FeeLeg,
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
    maker_min_return: u128,
    maker_salt: Field,
    maker_fee: FeeLeg,
    received_note: Note,
    received_eph: Field,
    received_blind: Field,
    change_note: Note,
    change_eph: Field,
    change_blind: Field,
) -> pub [Field; SETTLE_OUT_LEN] {
    let _ = hook_root;
    // verification_key is a witness the prover supplies; only INTENT_VK_HASH ties it to swap_intent.
    std::verify_proof_with_type(
        verification_key,
        intent_proof,
        intent_public_inputs,
        INTENT_VK_HASH,
        PROOF_TYPE,
    );
    kage_lib::settle(
        bound_params_hash,
        time_word,
        ks_root,
        EmbeddedCurvePoint { x: compliance_pubkey_x, y: compliance_pubkey_y },
        intent_public_inputs,
        taker_min_return,
        taker_salt,
        taker_fee,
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
        maker_min_return,
        maker_salt,
        maker_fee,
        received_note,
        received_eph,
        received_blind,
        change_note,
        change_eph,
        change_blind,
    )
}
