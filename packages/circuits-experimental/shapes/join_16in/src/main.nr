//! Sixteen-input join: up to 16 same-owner notes into one self note, one key derivation. Unused slots are value-0
//! dummies, so the chain sees 16 nullifiers whatever the real count. The output's parents is a commitment to the
//! consumed index list, because 16 indexes do not fit the two-index packing; the list itself travels encrypted
//! (three words) so compliance can trace the consumed notes.

use ::ecdh::Point;
use ::shapes_lib::{
    commit_parents, decrypt_parents_list, encrypt_parents_list, parent_slots, spend_same_owner,
};
use ::shared::{conservation, lean_imt_inclusion_proof, mint, TREE_DEPTH};
use ::shared::note::Note;
use ::shared::test_fixtures::{FIXTURE_COMPLIANCE_X, FIXTURE_COMPLIANCE_Y};

global N_IN: u32 = 16;
global LIST_WORDS: u32 = 3;

fn main(
    compliance_pubkey_x: pub Field,
    compliance_pubkey_y: pub Field,
    in_notes: [Note; N_IN],
    spend_scalar: Field,
    in_indexes: [Field; N_IN],
    in_paths: [[Field; TREE_DEPTH]; N_IN],
    dummy_r: [Field; N_IN],
    root: Field,
    note_out: Note,
    eph_out: Field,
) -> pub ([Field; N_IN], Field, Field, Field, [Field; 7], [Field; LIST_WORDS]) {
    let compliance_pk = Point { x: compliance_pubkey_x, y: compliance_pubkey_y };
    mint::assert_valid_compliance_pk(compliance_pk);

    let spent = spend_same_owner(in_notes, spend_scalar, in_indexes, in_paths, dummy_r, root);

    let mut values = [0; N_IN];
    for i in 0..N_IN {
        assert(in_notes[i].asset_id == note_out.asset_id, "input asset mismatch");
        values[i] = in_notes[i].value;
    }
    conservation::assert_conserved(values, [note_out.value], 0);
    assert(
        note_out.parents == commit_parents(in_indexes, spent.is_dummy),
        "output parents not bound to consumed inputs",
    );

    let parents_list = encrypt_parents_list(in_indexes, spent.is_dummy, note_out.psi);

    let out = mint::mint_self_note(note_out, eph_out, compliance_pk);

    (spent.nullifiers, root, out.leaf, out.eph_pub.x, out.ciphertext, parents_list)
}

global SELF_OWNER: Field = 0x2874ae964d8b283e2f521a7f14125fc92747bb9770139b8d4b70ee09e2d83785;
global LEAF_A: Field = 0x1a6b6e47769e1f5de94e5ce9f3094b49cc9967d5ba3ef90df6af6598ca26d41b;
global LEAF_B: Field = 0x2065744fd5ee65c5747ac8277513f27eadda10f02f9b5bb58d28131ec808b102;
global ROOT_AB: Field = 0x015c488460086ad829ce11c0704ddbebe2e468ddba865417999c867a7b29b28c;
global OUT_PSI: Field = 0x09fb1bde9d635c97fa5a0884a8a38d961cec75db95e76629aabec8b63baec84a;
global OUT_EPH: Field = 28;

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

fn output(value: u128, parents: Field) -> Note {
    let mut n = input(value, OUT_PSI);
    n.parents = parents;
    n
}

struct Witness {
    notes: [Note; N_IN],
    indexes: [Field; N_IN],
    paths: [[Field; TREE_DEPTH]; N_IN],
    dummy_r: [Field; N_IN],
    root: Field,
}

// The join golden's two notes at leaves 0 and 1, then 14 dummies.
fn two_real() -> Witness {
    let mut notes = [input(0, 0x2a); N_IN];
    notes[0] = input(
        100,
        0x271c8cc2341079e393fa781a5e7b4664b27b649d4f0277a53110b7937ed9fada,
    );
    notes[1] = input(
        50,
        0x22c2ddd73188e4c766c528228312ae28595623aba1a5c5341a8f7154943842d3,
    );
    let mut paths = [[0; TREE_DEPTH]; N_IN];
    paths[0][0] = LEAF_B;
    paths[1][0] = LEAF_A;
    let mut indexes = [0; N_IN];
    indexes[1] = 1;
    let mut dummy_r = [0; N_IN];
    for i in 2..N_IN {
        dummy_r[i] = 0x1bad5eed + i as Field;
    }
    Witness { notes, indexes, paths, dummy_r, root: ROOT_AB }
}

// Sixteen real notes at leaves 0..15. Every internal node is built with the production fold itself (the leftmost
// leaf of a block folded with its in-block siblings), so this test adds no second tree implementation.
fn sixteen_real() -> Witness {
    let mut notes = [input(0, 0); N_IN];
    let mut leaves = [0; N_IN];
    let mut indexes = [0; N_IN];
    for i in 0..N_IN {
        notes[i] = input((i + 1) as u128, 0x5000 + i as Field);
        leaves[i] = notes[i].leaf();
        indexes[i] = i as Field;
    }
    let mut l1 = [0; 8];
    for j in 0..8 {
        l1[j] = lean_imt_inclusion_proof(leaves[2 * j], 0, [leaves[2 * j + 1]]);
    }
    let mut l2 = [0; 4];
    for j in 0..4 {
        l2[j] = lean_imt_inclusion_proof(leaves[4 * j], 0, [leaves[4 * j + 1], l1[2 * j + 1]]);
    }
    let mut l3 = [0; 2];
    for j in 0..2 {
        l3[j] = lean_imt_inclusion_proof(
            leaves[8 * j],
            0,
            [leaves[8 * j + 1], l1[4 * j + 1], l2[2 * j + 1]],
        );
    }
    let root = lean_imt_inclusion_proof(leaves[0], 0, [leaves[1], l1[1], l2[1], l3[1]]);
    let mut paths = [[0; TREE_DEPTH]; N_IN];
    for i in 0..N_IN {
        paths[i][0] = leaves[i ^ 1];
        paths[i][1] = l1[(i >> 1) ^ 1];
        paths[i][2] = l2[(i >> 2) ^ 1];
        paths[i][3] = l3[(i >> 3) ^ 1];
    }
    Witness { notes, indexes, paths, dummy_r: [0; N_IN], root }
}

fn run(w: Witness, out: Note) -> ([Field; N_IN], Field, Field, [Field; LIST_WORDS]) {
    let (nfs, root, leaf, _, _, list) = main(
        FIXTURE_COMPLIANCE_X,
        FIXTURE_COMPLIANCE_Y,
        w.notes,
        789,
        w.indexes,
        w.paths,
        w.dummy_r,
        w.root,
        out,
        OUT_EPH,
    );
    (nfs, root, leaf, list)
}

fn dummy_flags(real: u32) -> [bool; N_IN] {
    let mut flags = [true; N_IN];
    for i in 0..N_IN {
        if i < real {
            flags[i] = false;
        }
    }
    flags
}

// Two real inputs carry the join golden's nullifiers and root; the 14 dummy nullifiers are pairwise distinct.
#[test]
fn test_two_real_fourteen_dummies_kat() {
    let w = two_real();
    let parents = commit_parents(w.indexes, dummy_flags(2));
    assert(parents == 0x2d9da4d67b0dd39191d2055a0ed1ba45e9ff3c1f4230b1c67ae3384f63eb71a4);
    let (nfs, root, leaf, list) = run(w, output(150, parents));
    assert(list[0] == 0x2a04d4c3cdc920ae60c798087b7616cf7c808325ab647ea2798e8a9de90fdd05);
    assert(list[1] == 0x1b81ba0c5361648f8493f868a2a1a17da1f486837f985a07c961955b709176c5);
    assert(list[2] == 0x27a5bd4de9c752a9f699bf258efb2e7c34a90e0bdf778acb89186bccc434253d);
    let slots: [Field; N_IN] = decrypt_parents_list(list, OUT_PSI);
    assert(slots == parent_slots(two_real().indexes, dummy_flags(2)));
    assert(nfs[0] == 0x0d03e7c701405c0572f9c8904d08cadc64679d2fb2c7430cf3b691c2fc0517e0);
    assert(nfs[1] == 0x0ce50a6b4132e77d1aba13c3d3763957eb373bfe81e4cd1582e1b9ac26f143eb);
    assert(root == ROOT_AB);
    assert(leaf == 0x1f9cbac812a439f25b00773ff293aae8aa066b2997bac0b5af3210a8900059f7);
    for i in 0..N_IN {
        for j in (i + 1)..N_IN {
            assert(nfs[i] != nfs[j]);
        }
    }
}

#[test]
fn test_sixteen_real_inputs() {
    let w = sixteen_real();
    let parents = commit_parents(w.indexes, dummy_flags(16));
    assert(parents == 0x1e7bc1da74d5a19f86d01334113667915371f9136ae141379777bfcb9d64966a);
    let indexes = w.indexes;
    let (_, root, leaf, list) = run(w, output(136, parents));
    let slots: [Field; N_IN] = decrypt_parents_list(list, OUT_PSI);
    assert(slots == parent_slots(indexes, dummy_flags(16)));
    assert(slots[15] == 16);
    assert(root == 0x2c7dab81e1b496326e41f7f267f06b72ffba97ecd38c8046d86e9e85e88fb0d2);
    assert(leaf == 0x185fc6f7d5921ce58111d436c0a84c6d61b5bc34321ffed4609d6aaed90c9927);
}

#[test(should_fail_with = "input not under the shared root")]
fn audit_reject_one_input_outside_tree() {
    let mut w = sixteen_real();
    w.paths[9][2] = 0x0abc;
    let parents = commit_parents(w.indexes, dummy_flags(16));
    let _ = run(w, output(136, parents));
}

// The same real note in slots 0 and 2 around a dummy at index 0: every other check passes (each slot proves
// membership, the ordering check sees 0 < 1, the parents and values agree), so only the precede rule stops one 50
// note from minting 100 under two equal nullifiers.
fn same_note_across_a_dummy_gap() -> (Witness, Field) {
    let mut w = two_real();
    let b = w.notes[1];
    let b_path = w.paths[1];
    w.notes[0] = b;
    w.indexes[0] = 1;
    w.paths[0] = b_path;
    w.notes[1] = input(0, 0x2a);
    w.indexes[1] = 0;
    w.paths[1] = [0; TREE_DEPTH];
    w.dummy_r[1] = 0x1bad5eed;
    w.notes[2] = b;
    w.indexes[2] = 1;
    w.paths[2] = b_path;
    let mut flags = [true; N_IN];
    flags[0] = false;
    flags[2] = false;
    let parents = commit_parents(w.indexes, flags);
    (w, parents)
}

#[test(should_fail_with = "real inputs must precede dummies")]
fn audit_reject_real_after_dummy() {
    let (w, parents) = same_note_across_a_dummy_gap();
    let _ = run(w, output(100, parents));
}

// Two slots holding one note at one index: only the strict ordering stops a doubled value under equal nullifiers.
#[test(should_fail_with = "real inputs must be strictly index-ordered")]
fn audit_reject_same_note_twice() {
    let mut w = two_real();
    w.notes[1] = w.notes[0];
    w.indexes[1] = 0;
    w.paths[1] = w.paths[0];
    let parents = commit_parents(w.indexes, dummy_flags(2));
    let _ = run(w, output(200, parents));
}

#[test(should_fail_with = "value not conserved")]
fn audit_reject_value_inflation() {
    let w = two_real();
    let parents = commit_parents(w.indexes, dummy_flags(2));
    let _ = run(w, output(151, parents));
}

#[test(should_fail_with = "output parents not bound to consumed inputs")]
fn audit_reject_packed_parents() {
    let _ = run(two_real(), output(150, 0x100000000));
}
