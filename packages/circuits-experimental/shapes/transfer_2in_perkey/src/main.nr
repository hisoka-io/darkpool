//! Calibration shape: today's join inputs (one key derivation per input) with today's transfer outputs. It
//! measures what one shared key derivation saves against transfer_2in.

use ::ecdh::Point;
use ::shared::{conservation, mint, TREE_DEPTH, verify_spend};
use ::shared::note::{assert_parents_bound, Note, PARENTS_HIDDEN};
use ::shared::test_fixtures::{FIXTURE_COMPLIANCE_X, FIXTURE_COMPLIANCE_Y};

fn main(
    compliance_pubkey_x: pub Field,
    compliance_pubkey_y: pub Field,
    recipient_spend_pub: Point,
    recipient_view_pub: Point,
    note_a: Note,
    spend_scalar_a: Field,
    index_a: Field,
    path_a: [Field; TREE_DEPTH],
    note_b: Note,
    spend_scalar_b: Field,
    index_b: Field,
    path_b: [Field; TREE_DEPTH],
    memo_note: Note,
    memo_eph: Field,
    change_note: Note,
    change_eph: Field,
) -> pub (Field, Field, Field, Field, Field, Field, Field, [Field; 7], Field, Field, [Field; 7]) {
    let compliance_pk = Point { x: compliance_pubkey_x, y: compliance_pubkey_y };
    mint::assert_valid_compliance_pk(compliance_pk);

    let (nullifier_a, root_a) = verify_spend(note_a, spend_scalar_a, index_a, path_a);
    let (nullifier_b, root_b) = verify_spend(note_b, spend_scalar_b, index_b, path_b);
    assert(root_a == root_b, "inputs must share a root");
    assert(nullifier_a != nullifier_b, "cannot spend a note twice");
    assert((index_a as u32) < (index_b as u32), "inputs must be strictly index-ordered");

    assert(note_a.asset_id == memo_note.asset_id, "memo asset mismatch");
    assert(note_b.asset_id == memo_note.asset_id, "memo asset mismatch");
    assert(change_note.asset_id == memo_note.asset_id, "change asset mismatch");
    assert(memo_eph != change_eph, "ephemerals must be distinct");
    conservation::assert_conserved(
        [note_a.value, note_b.value],
        [memo_note.value, change_note.value],
        0,
    );
    assert(memo_note.parents == PARENTS_HIDDEN, "memo parents must be hidden sentinel");
    assert_parents_bound(change_note, [index_a, index_b]);

    let memo = mint::mint_incoming_note(
        memo_note,
        memo_eph,
        compliance_pk,
        recipient_spend_pub,
        recipient_view_pub,
    );
    let change = mint::mint_self_note(change_note, change_eph, compliance_pk);

    (
        nullifier_a, nullifier_b, root_a, memo.leaf, memo.eph_pub.x, memo.tag, memo.cek_wrap,
        memo.ciphertext, change.leaf, change.eph_pub.x, change.ciphertext,
    )
}

global SELF_OWNER: Field = 0x2874ae964d8b283e2f521a7f14125fc92747bb9770139b8d4b70ee09e2d83785;
global LEAF_A: Field = 0x1a6b6e47769e1f5de94e5ce9f3094b49cc9967d5ba3ef90df6af6598ca26d41b;
global LEAF_B: Field = 0x2065744fd5ee65c5747ac8277513f27eadda10f02f9b5bb58d28131ec808b102;

fn input(value: u128, psi: Field) -> Note {
    Note {
        note_version: 1,
        asset_id: 0x1234567890123456789012345678901234567890,
        note_type: 0,
        conditions_hash: 0,
        value,
        owner: SELF_OWNER,
        psi,
        parents: 0,
    }
}

fn recipient() -> Point {
    Point {
        x: 0x1b16e357953d68d73398c838aa883cc65ddae2aef75a4bc437e4232afdbe43c8,
        y: 0x02d7ee0be055310d2895c5ed5090a8aa1c700e73c64294f1e817ec77f46b4fdc,
    }
}

fn memo_note() -> Note {
    Note {
        note_version: 1,
        asset_id: 0x1234567890123456789012345678901234567890,
        note_type: 0,
        conditions_hash: 0,
        value: 40,
        owner: 0x1113074e2fb269d979ad2b64e6fe70b1967c67b007b706600603b847306aefe3,
        psi: 0x017131231dbfc29f6bdfb775d6e859c148b7379acc2844380ff9f824fa7073ad,
        parents: PARENTS_HIDDEN,
    }
}

fn run(change_value: u128) -> (Field, Field, Field) {
    let mut path_a = [0; TREE_DEPTH];
    path_a[0] = LEAF_B;
    let mut path_b = [0; TREE_DEPTH];
    path_b[0] = LEAF_A;
    let mut change = input(
        change_value,
        0x0b78b93ec011fe550e1f125af7f7fa286a69a839cca56d248fa04abfe9312f7b,
    );
    change.parents = 0x100000000;
    let (nf_a, nf_b, root, _, _, _, _, _, _, _, _) = main(
        FIXTURE_COMPLIANCE_X,
        FIXTURE_COMPLIANCE_Y,
        recipient(),
        recipient(),
        input(
            100,
            0x271c8cc2341079e393fa781a5e7b4664b27b649d4f0277a53110b7937ed9fada,
        ),
        789,
        0,
        path_a,
        input(
            50,
            0x22c2ddd73188e4c766c528228312ae28595623aba1a5c5341a8f7154943842d3,
        ),
        789,
        1,
        path_b,
        memo_note(),
        15,
        change,
        9,
    );
    (nf_a, nf_b, root)
}

#[test]
fn test_two_keys_kat() {
    let (nf_a, nf_b, root) = run(110);
    assert(nf_a == 0x0d03e7c701405c0572f9c8904d08cadc64679d2fb2c7430cf3b691c2fc0517e0);
    assert(nf_b == 0x0ce50a6b4132e77d1aba13c3d3763957eb373bfe81e4cd1582e1b9ac26f143eb);
    assert(root == 0x015c488460086ad829ce11c0704ddbebe2e468ddba865417999c867a7b29b28c);
}

#[test(should_fail_with = "value not conserved")]
fn audit_reject_value_inflation() {
    let _ = run(111);
}
