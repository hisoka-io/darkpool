//! Universal circle spend: today's transfer, plus the spent note's circle condition and one recursive proof of
//! that circle's policy over this exact action. The change stays with the spent note's owner under the same
//! circle condition for every circle, so a policy judges only the payment. Public outputs are word-for-word the
//! transfer's, so a verifier sees no circle id, policy key or params.

use ::circle_lib::{
    action_digest, assert_change_stays, mint_conditioned_self_note, POLICY_PROOF_LEN, POLICY_VK_LEN,
    verify_circle_policy,
};
use ::ecdh::Point;
use ::shared::{conservation, mint, TREE_DEPTH, verify_spend};
use ::shared::note::{assert_parents_bound, Note, PARENTS_HIDDEN};

fn main(
    compliance_pubkey_x: pub Field,
    compliance_pubkey_y: pub Field,
    recipient_spend_pub: Point,
    recipient_view_pub: Point,
    old_note: Note,
    spend_scalar: Field,
    old_note_index: Field,
    old_note_path: [Field; TREE_DEPTH],
    memo_note: Note,
    memo_eph: Field,
    change_note: Note,
    change_eph: Field,
    circle_id: Field,
    policy_vk_hash: Field,
    params_hash: Field,
    policy_vk: [Field; POLICY_VK_LEN],
    policy_proof: [Field; POLICY_PROOF_LEN],
) -> pub (Field, Field, Field, Field, Field, Field, [Field; 7], Field, Field, [Field; 7]) {
    let compliance_pk = Point { x: compliance_pubkey_x, y: compliance_pubkey_y };
    mint::assert_valid_compliance_pk(compliance_pk);

    let (nullifier, computed_root) =
        verify_spend(old_note, spend_scalar, old_note_index, old_note_path);

    assert(old_note.asset_id == memo_note.asset_id, "memo asset mismatch");
    assert(old_note.asset_id == change_note.asset_id, "change asset mismatch");
    assert(memo_eph != change_eph, "ephemerals must be distinct");
    conservation::assert_conserved([old_note.value], [memo_note.value, change_note.value], 0);
    assert(memo_note.parents == PARENTS_HIDDEN, "memo parents must be hidden sentinel");
    assert_parents_bound(change_note, [old_note_index, 0]);

    let memo = mint::mint_incoming_note(
        memo_note,
        memo_eph,
        compliance_pk,
        recipient_spend_pub,
        recipient_view_pub,
    );
    assert_change_stays(old_note, change_note);
    let change = mint_conditioned_self_note(change_note, change_eph, compliance_pk);

    verify_circle_policy(
        old_note.conditions_hash,
        circle_id,
        policy_vk_hash,
        params_hash,
        action_digest(nullifier, old_note.leaf(), memo.leaf, change.leaf),
        policy_vk,
        policy_proof,
    );

    (
        nullifier, computed_root, memo.leaf, memo.eph_pub.x, memo.tag, memo.cek_wrap,
        memo.ciphertext, change.leaf, change.eph_pub.x, change.ciphertext,
    )
}
