//! Two-input transfer: up to two same-owner notes behind one key derivation, a payment memo and a change note.
//! A value-0 second input is a dummy, so one circuit serves one-note and two-note payments.

use ::ecdh::Point;
use ::shapes_lib::spend_same_owner;
use ::shared::{conservation, lean_imt_inclusion_proof, mint, TREE_DEPTH};
use ::shared::note::{assert_parents_bound, Note, PARENTS_HIDDEN};
use ::shared::test_fixtures::{FIXTURE_COMPLIANCE_X, FIXTURE_COMPLIANCE_Y, fixture_note};

fn main(
    compliance_pubkey_x: pub Field,
    compliance_pubkey_y: pub Field,
    recipient_spend_pub: Point,
    recipient_view_pub: Point,
    in_notes: [Note; 2],
    spend_scalar: Field,
    in_indexes: [Field; 2],
    in_paths: [[Field; TREE_DEPTH]; 2],
    dummy_r: [Field; 2],
    root: Field,
    memo_note: Note,
    memo_eph: Field,
    change_note: Note,
    change_eph: Field,
) -> pub (Field, Field, Field, Field, Field, Field, Field, [Field; 7], Field, Field, [Field; 7]) {
    let compliance_pk = Point { x: compliance_pubkey_x, y: compliance_pubkey_y };
    mint::assert_valid_compliance_pk(compliance_pk);

    let spent = spend_same_owner(in_notes, spend_scalar, in_indexes, in_paths, dummy_r, root);

    assert(in_notes[0].asset_id == memo_note.asset_id, "memo asset mismatch");
    assert(in_notes[1].asset_id == memo_note.asset_id, "memo asset mismatch");
    assert(change_note.asset_id == memo_note.asset_id, "change asset mismatch");
    assert(memo_eph != change_eph, "ephemerals must be distinct");
    conservation::assert_conserved(
        [in_notes[0].value, in_notes[1].value],
        [memo_note.value, change_note.value],
        0,
    );
    assert(memo_note.parents == PARENTS_HIDDEN, "memo parents must be hidden sentinel");
    let second_parent = if spent.is_dummy[1] { 0 } else { in_indexes[1] };
    assert_parents_bound(change_note, [in_indexes[0], second_parent]);

    let memo = mint::mint_incoming_note(
        memo_note,
        memo_eph,
        compliance_pk,
        recipient_spend_pub,
        recipient_view_pub,
    );
    let change = mint::mint_self_note(change_note, change_eph, compliance_pk);

    (
        spent.nullifiers[0], spent.nullifiers[1], root, memo.leaf, memo.eph_pub.x, memo.tag,
        memo.cek_wrap, memo.ciphertext, change.leaf, change.eph_pub.x, change.ciphertext,
    )
}

global CX: Field = FIXTURE_COMPLIANCE_X;
global CY: Field = FIXTURE_COMPLIANCE_Y;
global SELF_OWNER: Field = 0x2874ae964d8b283e2f521a7f14125fc92747bb9770139b8d4b70ee09e2d83785;
global LEAF_A: Field = 0x1a6b6e47769e1f5de94e5ce9f3094b49cc9967d5ba3ef90df6af6598ca26d41b;
global LEAF_B: Field = 0x2065744fd5ee65c5747ac8277513f27eadda10f02f9b5bb58d28131ec808b102;
global ROOT_AB: Field = 0x015c488460086ad829ce11c0704ddbebe2e468ddba865417999c867a7b29b28c;
global ROOT_FIXTURE: Field = 0x09b087f618ba26b56f02ad1438a08cf9681445de37e85771c2e77f3058e0a551;
global DUMMY_R: Field = 0x1bad5eed;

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

fn note_a() -> Note {
    input(
        100,
        0x271c8cc2341079e393fa781a5e7b4664b27b649d4f0277a53110b7937ed9fada,
    )
}

fn note_b() -> Note {
    input(
        50,
        0x22c2ddd73188e4c766c528228312ae28595623aba1a5c5341a8f7154943842d3,
    )
}

fn dummy() -> Note {
    input(0, 0x2a)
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

fn change_note(value: u128, parents: Field) -> Note {
    Note {
        note_version: 1,
        asset_id: 0x1234567890123456789012345678901234567890,
        note_type: 0,
        conditions_hash: 0,
        value,
        owner: SELF_OWNER,
        psi: 0x0b78b93ec011fe550e1f125af7f7fa286a69a839cca56d248fa04abfe9312f7b,
        parents,
    }
}

fn recipient() -> Point {
    Point {
        x: 0x1b16e357953d68d73398c838aa883cc65ddae2aef75a4bc437e4232afdbe43c8,
        y: 0x02d7ee0be055310d2895c5ed5090a8aa1c700e73c64294f1e817ec77f46b4fdc,
    }
}

fn paths_ab() -> [[Field; TREE_DEPTH]; 2] {
    let mut path_a = [0; TREE_DEPTH];
    path_a[0] = LEAF_B;
    let mut path_b = [0; TREE_DEPTH];
    path_b[0] = LEAF_A;
    [path_a, path_b]
}

fn run(
    notes: [Note; 2],
    indexes: [Field; 2],
    paths: [[Field; TREE_DEPTH]; 2],
    root: Field,
    memo: Note,
    change: Note,
) -> (Field, Field, Field, Field, Field, Field, Field, [Field; 7], Field, Field, [Field; 7]) {
    main(
        CX,
        CY,
        recipient(),
        recipient(),
        notes,
        789,
        indexes,
        paths,
        [0, DUMMY_R],
        root,
        memo,
        15,
        change,
        9,
    )
}

// The join golden's two inputs: nullifiers and root must equal the join circuit's, the memo the transfer golden's.
#[test]
fn test_two_inputs_kat() {
    let (nf0, nf1, root, memo_leaf, memo_x, tag, cek_wrap, _, ch_leaf, ch_x, _) = run(
        [note_a(), note_b()],
        [0, 1],
        paths_ab(),
        ROOT_AB,
        memo_note(),
        change_note(110, 0x100000000),
    );
    assert(nf0 == 0x0d03e7c701405c0572f9c8904d08cadc64679d2fb2c7430cf3b691c2fc0517e0);
    assert(nf1 == 0x0ce50a6b4132e77d1aba13c3d3763957eb373bfe81e4cd1582e1b9ac26f143eb);
    assert(root == ROOT_AB);
    assert(memo_leaf == 0x24865e6a40c43311de26adacd9309c99c518638e7f6ff3c5823e275ae350d92a);
    assert(memo_x == 0x0d2c8ddcfdd735e9fdd0d51538022ba533cfa83b81d2acec70b17f505c17f048);
    assert(tag == recipient().x);
    assert(cek_wrap == 0x1c26e418b18e2072f8862447c7abbff3cc888b9bef1976bf14d7cf6910a926a0);
    assert(ch_leaf == 0x261ff341f4f3185c870e79cd948bec2c0d41089a7657eecf42e98ec07ead974e);
    assert(ch_x == 0x0a677185fd6cd905b6a544b1006f4b3ea4a0dd596d47cabdab76a305859d928f);
}

// One real input plus a dummy reproduces the one-input transfer golden byte for byte.
#[test]
fn test_dummy_second_input_matches_one_input_transfer() {
    let (nf0, nf1, root, memo_leaf, _, _, _, memo_ct, ch_leaf, _, ch_ct) = run(
        [fixture_note(), dummy()],
        [0, 0],
        [[0; TREE_DEPTH], [0; TREE_DEPTH]],
        ROOT_FIXTURE,
        memo_note(),
        change_note(60, 0),
    );
    assert(nf0 == 0x2761654f0b4e9f47ac9bafe900c723ead042a888da718a34b6ecc8036850755e);
    assert(nf1 == 0x1ea9c5f253c0169522d55441b5a10d7484fad3ab05a41da28fbbdf9c0a6f4a9a);
    assert(root == ROOT_FIXTURE);
    assert(memo_leaf == 0x24865e6a40c43311de26adacd9309c99c518638e7f6ff3c5823e275ae350d92a);
    assert(memo_ct[0] == 0x068ce47d657722bad36cdc4a62ea2eda509a4d750d3aed5a6217f6bac4126413);
    assert(ch_leaf == 0x1dfb591c5a79719d6d3b8f3c602079a6c186a567bd8b3d1d8e7993a660ac5983);
    assert(ch_ct[6] == 0x186a5c31e828e71e5f90dd57189b8c718fc107fecda0a132f22e705a6896c8d6);
}

// A dummy's index is a free witness, so it must not reach the change note's parents.
#[test]
fn test_dummy_index_stays_out_of_parents() {
    let mut dummy_path = [0; TREE_DEPTH];
    dummy_path[0] = 0x11;
    dummy_path[2] = 0x22;
    let (_, _, _, _, _, _, _, _, ch_leaf, _, _) = run(
        [fixture_note(), dummy()],
        [0, 5],
        [[0; TREE_DEPTH], dummy_path],
        ROOT_FIXTURE,
        memo_note(),
        change_note(60, 0),
    );
    assert(ch_leaf == 0x1dfb591c5a79719d6d3b8f3c602079a6c186a567bd8b3d1d8e7993a660ac5983);
}

// A non-zero input is never a dummy, so it must sit under the shared root.
#[test(should_fail_with = "input not under the shared root")]
fn audit_reject_valued_input_outside_tree() {
    let mut paths = paths_ab();
    paths[1][0] = 0x0abc;
    let _ = run(
        [note_a(), note_b()],
        [0, 1],
        paths,
        ROOT_AB,
        memo_note(),
        change_note(110, 0x100000000),
    );
}

#[test(should_fail_with = "value not conserved")]
fn audit_reject_value_inflation() {
    let _ = run(
        [note_a(), note_b()],
        [0, 1],
        paths_ab(),
        ROOT_AB,
        memo_note(),
        change_note(111, 0x100000000),
    );
}

#[test(should_fail_with = "real inputs must be strictly index-ordered")]
fn audit_reject_unordered_inputs() {
    let paths = paths_ab();
    let _ = run(
        [note_b(), note_a()],
        [1, 0],
        [paths[1], paths[0]],
        ROOT_AB,
        memo_note(),
        change_note(110, 0x1),
    );
}

// Two value-0 dummies under a free root and zero outputs pass every other check; without the first-real rule the
// posted root would come from no inclusion proof at all.
#[test(should_fail_with = "the first input must be real")]
fn audit_reject_dummy_first() {
    let mut memo = memo_note();
    memo.value = 0;
    let _ = run(
        [dummy(), dummy()],
        [0, 0],
        [[0; TREE_DEPTH], [0; TREE_DEPTH]],
        0x1234,
        memo,
        change_note(0, 0),
    );
}

// The foreign note IS in the tree (the root is rebuilt over it), so the owner check is the only thing between a
// spender and a note it holds the opening of but not the key for.
#[test(should_fail_with = "spender does not own this note")]
fn audit_reject_foreign_second_input() {
    let a = note_a();
    let mut b = note_b();
    b.owner = 0x1113074e2fb269d979ad2b64e6fe70b1967c67b007b706600603b847306aefe3;
    let mut path_a = [0; TREE_DEPTH];
    path_a[0] = b.leaf();
    let mut path_b = [0; TREE_DEPTH];
    path_b[0] = a.leaf();
    let _ = run(
        [a, b],
        [0, 1],
        [path_a, path_b],
        lean_imt_inclusion_proof(a.leaf(), 0, [b.leaf()]),
        memo_note(),
        change_note(110, 0x100000000),
    );
}

// One note in both slots at one index: only the strict ordering stops a doubled value under equal nullifiers.
#[test(should_fail_with = "real inputs must be strictly index-ordered")]
fn audit_reject_same_note_twice() {
    let path_a = paths_ab()[0];
    let _ = run(
        [note_a(), note_a()],
        [0, 0],
        [path_a, path_a],
        ROOT_AB,
        memo_note(),
        change_note(160, 0),
    );
}

#[test(should_fail_with = "output parents not bound to consumed inputs")]
fn audit_reject_change_parents_dropping_second_input() {
    let _ = run(
        [note_a(), note_b()],
        [0, 1],
        paths_ab(),
        ROOT_AB,
        memo_note(),
        change_note(110, 0),
    );
}
