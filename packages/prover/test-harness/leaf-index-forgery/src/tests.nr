use crate::{inclusion_without_index_binding, main};
use shared::{grumpkin, keys, lean_imt_inclusion_proof, spend, TREE_DEPTH};
use shared::note::{Note, NOTE_VERSION, pack_parents};

global TWO_POW_32: Field = 4294967296;
global GENESIS: Field = 0x67;
global PSI: Field = 0x0a11ce;
global NK: Field = 8;
// The recovery word of the shared owner known answer (shared keys.nr).
global OWNER_TAG: Field = 0x221b8757ee2cae023850ade2621e292302adc3a68359d1db9487eee6ae6838bc;
global C_SECRET: Field = 0x0c0ffee;

// Leaf 1 of a two-leaf tree: its level-0 sibling is the genesis leaf at index 0, every higher level is empty.
fn path() -> [Field; TREE_DEPTH] {
    let mut p = [0; TREE_DEPTH];
    p[0] = GENESIS;
    p
}

fn note() -> Note {
    let ak = grumpkin::fixed_base(1);
    let nk_x = grumpkin::fixed_base(NK).x;
    Note {
        note_version: NOTE_VERSION,
        asset_id: 0x11234567890123456789012345678901234567890,
        note_type: 0,
        conditions_hash: 0,
        value: 100,
        owner: keys::owner(ak, nk_x, OWNER_TAG),
        psi: PSI,
        parents: 0,
        c_mint_x: grumpkin::fixed_base(C_SECRET).x,
    }
}

#[test]
fn honest_index_opens_the_leaf_in_both_folds() {
    let leaf = note().leaf();
    let root = lean_imt_inclusion_proof(leaf, 1, path());
    assert(root == inclusion_without_index_binding(leaf, 1, path()));
}

#[test(should_fail_with = "Field failed to decompose into specified 32 limbs")]
fn real_inclusion_rejects_an_index_at_2_pow_32_plus_k() {
    let _ = lean_imt_inclusion_proof(note().leaf(), TWO_POW_32 + 1, path());
}

#[test(should_fail_with = "Field failed to decompose into specified 32 limbs")]
fn spend_open_input_rejects_the_over_wide_index() {
    let n = note();
    let _ = spend::open_input(
        n,
        n.owner,
        NK,
        grumpkin::fixed_base(C_SECRET),
        TWO_POW_32 + 1,
        path(),
    );
}

#[test(should_fail_with = "non-canonical leaf index: right child at empty level")]
fn a_right_child_at_an_empty_level_is_refused() {
    let _ = lean_imt_inclusion_proof(note().leaf(), 3, path());
}

// The differential: with the binding removed, k and 2^32 + k prove one leaf under one root with two nullifiers.
#[test]
fn ablated_fold_gives_one_root_and_two_nullifiers() {
    let leaf = note().leaf();
    let shared_x = grumpkin::ecdh_x(NK, grumpkin::fixed_base(C_SECRET));
    let (root_honest, nf_honest) = main(leaf, 1, path(), shared_x, PSI);
    let (root_forged, nf_forged) = main(leaf, TWO_POW_32 + 1, path(), shared_x, PSI);
    assert(root_honest == root_forged);
    assert(root_honest == lean_imt_inclusion_proof(leaf, 1, path()));
    assert(nf_honest != nf_forged);
}

// A join's packed parents alias across the two words when the first index runs past 32 bits; the production fold
// refuses that first index, so an aliased packing never reaches the output.
#[test(should_fail_with = "Field failed to decompose into specified 32 limbs")]
fn an_aliased_parents_packing_needs_the_refused_index() {
    assert(pack_parents(1 + TWO_POW_32, 4) == pack_parents(1, 5));
    let n = note();
    let _ = spend::open_input(
        n,
        n.owner,
        NK,
        grumpkin::fixed_base(C_SECRET),
        1 + TWO_POW_32,
        path(),
    );
}
