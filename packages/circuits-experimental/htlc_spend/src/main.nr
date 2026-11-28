mod rule;
mod tests;

use ::ecdh::{bjj::BJJ, ECDHTrait, Point};
use ::poseidon::poseidon2::Poseidon2;
use ::shared::{assert_subgroup_scalar, conservation, lean_imt_inclusion_proof, mint, TREE_DEPTH};
use ::shared::note::{
    assert_asset_id, assert_parents_bound, Note, NOTE_TYPE_CONDITIONAL, NOTE_VERSION,
};
use rule::{Htlc, lock_hash, reveal_mask, Rule};

// Withdraw's public shape plus `current_timestamp` (in) and `reveal` (out). The branch is a private witness, so
// a claim and a refund look the same on chain; both post the same nullifier, so a note pays out once.
fn main(
    withdraw_value: pub u128,
    _recipient: pub Field,
    _intent_hash: pub Field,
    compliance_pubkey_x: pub Field,
    compliance_pubkey_y: pub Field,
    current_timestamp: pub Field,
    old_note: Note,
    rule: Rule,
    refund: bool,
    preimage: Field,
    reveal: Field,
    spend_scalar: Field,
    old_note_index: Field,
    old_note_path: [Field; TREE_DEPTH],
    change_note: Note,
    change_eph: Field,
) -> pub (Field, Field, Field, Field, Field, [Field; 7], Field) {
    let compliance_pk = Point { x: compliance_pubkey_x, y: compliance_pubkey_y };
    mint::assert_valid_compliance_pk(compliance_pk);
    // Bound here as well as by the contract's ceiling, so soundness never rests on the caller.
    current_timestamp.assert_max_bit_size::<64>();

    let (nullifier, computed_root) = spend_htlc(
        old_note,
        rule,
        refund,
        preimage,
        reveal,
        spend_scalar,
        current_timestamp as u64,
        old_note_index,
        old_note_path,
    );

    assert(old_note.asset_id == change_note.asset_id, "asset mismatch");
    conservation::assert_conserved([old_note.value], [change_note.value], withdraw_value);
    assert_parents_bound(change_note, [old_note_index, 0]);

    let change = mint::mint_self_note(change_note, change_eph, compliance_pk);

    (
        nullifier, computed_root, old_note.asset_id, change.leaf, change.eph_pub.x,
        change.ciphertext, reveal,
    )
}

fn spend_htlc(
    note: Note,
    rule: Rule,
    refund: bool,
    preimage: Field,
    reveal: Field,
    spend_scalar: Field,
    now: u64,
    leaf_index: Field,
    path: [Field; TREE_DEPTH],
) -> (Field, Field) {
    assert(note.note_version == NOTE_VERSION, "unexpected note version");
    assert(note.note_type == NOTE_TYPE_CONDITIONAL, "unexpected note type");
    assert_asset_id(note.asset_id);
    assert(note.conditions_hash == rule.hash(), "conditions_hash does not open to the rule");
    let htlc = Htlc::open(rule);

    assert_subgroup_scalar(spend_scalar);
    let spender = pubkey_owner(BJJ::new(spend_scalar).derive_public_key());
    if refund {
        assert(spender == htlc.refund_owner, "spender does not own the refund branch");
        assert(now >= htlc.timeout, "HTLC refund before timeout");
    } else {
        assert(spender == note.owner, "spender does not own this note");
        assert(lock_hash(preimage) == htlc.hashlock, "preimage does not open the hashlock");
        assert(reveal == preimage + reveal_mask(note.psi), "reveal does not carry the preimage");
    }

    let root = lean_imt_inclusion_proof(note.leaf(), leaf_index, path);
    (nullifier(note.psi, leaf_index), root)
}

// Twins of shared's private owner::pubkey_owner and note_nullifier::nullifier, pinned to their KATs in tests.nr.
fn pubkey_owner(pk: Point) -> Field {
    Poseidon2::hash([pk.x, pk.y], 2)
}

fn nullifier(note_psi: Field, leaf_index: Field) -> Field {
    Poseidon2::hash([note_psi, leaf_index], 2)
}
