mod tests;

use ::shared_v2::{grumpkin, keys, message, mint, sponge, tags};
use ::shared_v2::note::NoteV2;
use std::embedded_curve_ops::EmbeddedCurvePoint;

// memo_id = H_CLAIM([value, asset_id, timelock, owner, salt]); the pool recomputes it when the memo is posted.
pub fn claim_memo_id(
    value: u128,
    asset_id: Field,
    timelock: Field,
    owner: Field,
    salt: Field,
) -> Field {
    sponge::hash(
        tags::CLAIM,
        [value as Field, asset_id, timelock, owner, salt],
    )
}

// The claim mints to the memo's own owner and is signed by its AK, so neither the payer (who knows the memo
// preimage) nor a relayer can claim it under an ephemeral the owner's wallet never derives.
fn main(
    memo_id: pub Field,
    bound_params_hash: pub Field,
    compliance_pubkey_x: pub Field,
    compliance_pubkey_y: pub Field,
    current_timestamp: pub Field,
    value: u128,
    asset_id: Field,
    timelock: Field,
    salt: Field,
    ak: EmbeddedCurvePoint,
    nk_pub: EmbeddedCurvePoint,
    sig_r: EmbeddedCurvePoint,
    sig_z: Field,
    note_out: NoteV2,
    eph: Field,
) -> pub (Field, Field, [Field; 5]) {
    let compliance_pk = EmbeddedCurvePoint { x: compliance_pubkey_x, y: compliance_pubkey_y };
    grumpkin::assert_valid_point(compliance_pk, "compliance key not on Grumpkin");
    grumpkin::assert_valid_point(nk_pub, "nullifier key not on Grumpkin");
    let owner = keys::owner(ak, nk_pub.x);
    assert(memo_id == claim_memo_id(value, asset_id, timelock, owner, salt), "memo id mismatch");

    timelock.assert_max_bit_size::<64>();
    current_timestamp.assert_max_bit_size::<64>();
    assert(current_timestamp as u64 >= timelock as u64, "timelock has not expired");

    assert(value != 0, "claim value must be non-zero");
    assert(note_out.value == value, "claim value mismatch");
    assert(note_out.asset_id == asset_id, "claim asset mismatch");
    assert(note_out.owner == owner, "claim must mint to the memo owner");
    assert(note_out.parents == 0, "claim parents must be zero");

    let minted = mint::mint_self(note_out, eph, compliance_pk, nk_pub.x);

    grumpkin::assert_schnorr(
        ak,
        sig_r,
        sig_z,
        message::claim(memo_id, minted.leaf, bound_params_hash),
    );

    (minted.leaf, minted.eph_x, minted.ciphertext)
}
