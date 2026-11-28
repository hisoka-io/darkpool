//! Cost probe for a uniform 2-in-2-out envelope: transfer_2in with both outputs minted on the incoming path, so
//! every output carries a tag and a key wrap and the chain cannot tell a payment from change. The gate delta
//! against transfer_2in is the price of one uniform output shape; a real envelope adds a private per-output kind
//! (a few selector gates) on top of this probe.

use ::ecdh::Point;
use ::shapes_lib::spend_same_owner;
use ::shared::{conservation, mint, TREE_DEPTH};
use ::shared::note::{assert_parents_bound, Note, PARENTS_HIDDEN};
use ::shared::test_fixtures::{FIXTURE_COMPLIANCE_X, FIXTURE_COMPLIANCE_Y};

fn main(
    compliance_pubkey_x: pub Field,
    compliance_pubkey_y: pub Field,
    out_spend_pubs: [Point; 2],
    out_view_pubs: [Point; 2],
    in_notes: [Note; 2],
    spend_scalar: Field,
    in_indexes: [Field; 2],
    in_paths: [[Field; TREE_DEPTH]; 2],
    dummy_r: [Field; 2],
    root: Field,
    out_notes: [Note; 2],
    out_ephs: [Field; 2],
) -> pub ([Field; 2], Field, [Field; 2], [Field; 2], [Field; 2], [Field; 2], [[Field; 7]; 2]) {
    let compliance_pk = Point { x: compliance_pubkey_x, y: compliance_pubkey_y };
    mint::assert_valid_compliance_pk(compliance_pk);

    let spent = spend_same_owner(in_notes, spend_scalar, in_indexes, in_paths, dummy_r, root);

    assert(in_notes[0].asset_id == out_notes[0].asset_id, "input asset mismatch");
    assert(in_notes[1].asset_id == out_notes[0].asset_id, "input asset mismatch");
    assert(out_notes[1].asset_id == out_notes[0].asset_id, "output asset mismatch");
    assert(out_ephs[0] != out_ephs[1], "ephemerals must be distinct");
    conservation::assert_conserved(
        [in_notes[0].value, in_notes[1].value],
        [out_notes[0].value, out_notes[1].value],
        0,
    );
    assert(out_notes[0].parents == PARENTS_HIDDEN, "payment parents must be hidden sentinel");
    let second_parent = if spent.is_dummy[1] { 0 } else { in_indexes[1] };
    assert_parents_bound(out_notes[1], [in_indexes[0], second_parent]);

    let mut leaves = [0; 2];
    let mut eph_xs = [0; 2];
    let mut tags = [0; 2];
    let mut wraps = [0; 2];
    let mut cts = [[0; 7]; 2];
    for j in 0..2 {
        let m = mint::mint_incoming_note(
            out_notes[j],
            out_ephs[j],
            compliance_pk,
            out_spend_pubs[j],
            out_view_pubs[j],
        );
        leaves[j] = m.leaf;
        eph_xs[j] = m.eph_pub.x;
        tags[j] = m.tag;
        wraps[j] = m.cek_wrap;
        cts[j] = m.ciphertext;
    }
    (spent.nullifiers, root, leaves, eph_xs, tags, wraps, cts)
}

global SELF_OWNER: Field = 0x2874ae964d8b283e2f521a7f14125fc92747bb9770139b8d4b70ee09e2d83785;
global RECIPIENT_OWNER: Field = 0x1113074e2fb269d979ad2b64e6fe70b1967c67b007b706600603b847306aefe3;
global LEAF_A: Field = 0x1a6b6e47769e1f5de94e5ce9f3094b49cc9967d5ba3ef90df6af6598ca26d41b;
global LEAF_B: Field = 0x2065744fd5ee65c5747ac8277513f27eadda10f02f9b5bb58d28131ec808b102;
global ROOT_AB: Field = 0x015c488460086ad829ce11c0704ddbebe2e468ddba865417999c867a7b29b28c;

fn note(value: u128, owner: Field, psi: Field, parents: Field) -> Note {
    Note {
        note_version: 1,
        asset_id: 0x1234567890123456789012345678901234567890,
        note_type: 0,
        conditions_hash: 0,
        value,
        owner,
        psi,
        parents,
    }
}

fn recipient() -> Point {
    Point {
        x: 0x1b16e357953d68d73398c838aa883cc65ddae2aef75a4bc437e4232afdbe43c8,
        y: 0x02d7ee0be055310d2895c5ed5090a8aa1c700e73c64294f1e817ec77f46b4fdc,
    }
}

fn run(second_value: u128) -> ([Field; 2], Field, [Field; 2], [Field; 2]) {
    let mut path_a = [0; TREE_DEPTH];
    path_a[0] = LEAF_B;
    let mut path_b = [0; TREE_DEPTH];
    path_b[0] = LEAF_A;
    let pay = note(
        40,
        RECIPIENT_OWNER,
        0x017131231dbfc29f6bdfb775d6e859c148b7379acc2844380ff9f824fa7073ad,
        PARENTS_HIDDEN,
    );
    let second = note(
        second_value,
        RECIPIENT_OWNER,
        0x0b78b93ec011fe550e1f125af7f7fa286a69a839cca56d248fa04abfe9312f7b,
        0x100000000,
    );
    let (nfs, root, leaves, _, tags, _, _) = main(
        FIXTURE_COMPLIANCE_X,
        FIXTURE_COMPLIANCE_Y,
        [recipient(), recipient()],
        [recipient(), recipient()],
        [
            note(
                100,
                SELF_OWNER,
                0x271c8cc2341079e393fa781a5e7b4664b27b649d4f0277a53110b7937ed9fada,
                0,
            ),
            note(
                50,
                SELF_OWNER,
                0x22c2ddd73188e4c766c528228312ae28595623aba1a5c5341a8f7154943842d3,
                0,
            ),
        ],
        789,
        [0, 1],
        [path_a, path_b],
        [0, 0],
        ROOT_AB,
        [pay, second],
        [15, 9],
    );
    (nfs, root, leaves, tags)
}

#[test]
fn test_uniform_outputs_kat() {
    let (nfs, root, leaves, tags) = run(110);
    assert(nfs[0] == 0x0d03e7c701405c0572f9c8904d08cadc64679d2fb2c7430cf3b691c2fc0517e0);
    assert(nfs[1] == 0x0ce50a6b4132e77d1aba13c3d3763957eb373bfe81e4cd1582e1b9ac26f143eb);
    assert(root == ROOT_AB);
    assert(leaves[0] == 0x24865e6a40c43311de26adacd9309c99c518638e7f6ff3c5823e275ae350d92a);
    assert(tags[0] == tags[1]);
}

#[test(should_fail_with = "value not conserved")]
fn audit_reject_value_inflation() {
    let _ = run(111);
}
