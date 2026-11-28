// Measurement circuit: today's transfer with its spend proof (a BabyJubJub scalar behind the owner) replaced by a
// secp256k1 ECDSA signature from a hardware key over an action digest the contract recomputes and passes in. Every
// other constraint is the production transfer's. Used only to price that spend path with `bb gates`.
use ::ecdh::Point;
use ::shared::{conservation, lean_imt_inclusion_proof, mint, TREE_DEPTH};
use ::shared::note::{
    assert_asset_id, assert_parents_bound, Note, NOTE_TYPE_STANDARD, NOTE_VERSION, PARENTS_HIDDEN,
};
use poseidon::poseidon2::Poseidon2;

fn be_limb(bytes: [u8; 32], offset: u32) -> Field {
    let mut acc: Field = 0;
    for i in 0..16 {
        acc = acc * 256 + bytes[offset + i] as Field;
    }
    acc
}

fn hardware_owner(key_x: [u8; 32], key_y: [u8; 32]) -> Field {
    Poseidon2::hash(
        [be_limb(key_x, 0), be_limb(key_x, 16), be_limb(key_y, 0), be_limb(key_y, 16)],
        4,
    )
}

fn main(
    compliance_pubkey_x: pub Field,
    compliance_pubkey_y: pub Field,
    action_digest_hi: pub Field,
    action_digest_lo: pub Field,
    recipient_spend_pub: Point,
    recipient_view_pub: Point,
    old_note: Note,
    hardware_key_x: [u8; 32],
    hardware_key_y: [u8; 32],
    hardware_signature: [u8; 64],
    old_note_index: Field,
    old_note_path: [Field; TREE_DEPTH],
    memo_note: Note,
    memo_eph: Field,
    change_note: Note,
    change_eph: Field,
) -> pub (Field, Field, Field, Field, Field, Field, [Field; 7], Field, Field, [Field; 7]) {
    let compliance_pk = Point { x: compliance_pubkey_x, y: compliance_pubkey_y };
    mint::assert_valid_compliance_pk(compliance_pk);

    let hi: [u8; 16] = action_digest_hi.to_be_bytes();
    let lo: [u8; 16] = action_digest_lo.to_be_bytes();
    let mut digest = [0; 32];
    for i in 0..16 {
        digest[i] = hi[i];
        digest[16 + i] = lo[i];
    }
    assert(
        std::ecdsa_secp256k1::verify_signature(
            hardware_key_x,
            hardware_key_y,
            hardware_signature,
            digest,
        ),
        "hardware signature does not verify",
    );
    assert(
        old_note.owner == hardware_owner(hardware_key_x, hardware_key_y),
        "hardware key does not own this note",
    );
    assert(old_note.note_type == NOTE_TYPE_STANDARD, "unexpected note type");
    assert(old_note.note_version == NOTE_VERSION, "unexpected note version");
    assert_asset_id(old_note.asset_id);
    let computed_root = lean_imt_inclusion_proof(old_note.leaf(), old_note_index, old_note_path);
    let nullifier = Poseidon2::hash([old_note.psi, old_note_index], 2);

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
    let change = mint::mint_self_note(change_note, change_eph, compliance_pk);

    (
        nullifier, computed_root, memo.leaf, memo.eph_pub.x, memo.tag, memo.cek_wrap,
        memo.ciphertext, change.leaf, change.eph_pub.x, change.ciphertext,
    )
}
