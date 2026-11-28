//! Shared pieces for the multi-input shape prototypes: N same-owner inputs behind one key derivation, value-0
//! dummy slots, and a parents commitment for more than two inputs.

use ::ecdh::{bjj::BJJ, ECDHTrait};
use ::poseidon::poseidon2::Poseidon2;
use ::shared::{assert_subgroup_scalar, owner, spend_membership_nullifier, TREE_DEPTH};
use ::shared::note::{Note, NOTE_TYPE_STANDARD};

// keccak256("hisoka.dummy_nf.v1") % BN254_Fr
pub global DUMMY_NF_DOMAIN: Field =
    0x306129f572d382531d3d5e342d4f14b08f286f3ab09b453c36ca7c028fca2303;
// keccak256("hisoka.parents_list.v1") % BN254_Fr
pub global PARENTS_LIST_DOMAIN: Field =
    0x15c1a18daf9eceb59d5431cdfcb53ca1a4bdc71098b5d2a686628a4b66d3bde1;

pub struct Spent<let N: u32> {
    pub nullifiers: [Field; N],
    pub is_dummy: [bool; N],
}

// A value-0 slot is a dummy: its membership is not enforced and it posts a nullifier from DUMMY_NF_DOMAIN. A payer
// chose the payee note's CEK and so knows its psi; if a dummy could post a real-domain nullifier, any payer could
// burn the note it paid. Real inputs come first, strictly index-ordered, which also makes their nullifiers distinct.
pub fn spend_same_owner<let N: u32>(
    notes: [Note; N],
    spend_scalar: Field,
    indexes: [Field; N],
    paths: [[Field; TREE_DEPTH]; N],
    dummy_r: [Field; N],
    root: Field,
) -> Spent<N> {
    assert_subgroup_scalar(spend_scalar);
    let spender = owner::pubkey_owner(BJJ::new(spend_scalar).derive_public_key());
    let mut nullifiers = [0; N];
    let mut is_dummy = [false; N];
    for i in 0..N {
        let note = notes[i];
        assert(note.owner == spender, "spender does not own this note");
        assert(note.note_type == NOTE_TYPE_STANDARD, "unexpected note type");
        // The u32 casts below are exact: this call range-binds every index to 32 bits.
        let (nf, computed_root) = spend_membership_nullifier(note, indexes[i], paths[i]);
        let dummy = note.value == 0;
        is_dummy[i] = dummy;
        if dummy {
            nullifiers[i] = Poseidon2::hash([DUMMY_NF_DOMAIN, dummy_r[i]], 2);
        } else {
            assert(computed_root == root, "input not under the shared root");
            nullifiers[i] = nf;
        }
    }
    assert(!is_dummy[0], "the first input must be real");
    for i in 1..N {
        if !is_dummy[i] {
            assert(!is_dummy[i - 1], "real inputs must precede dummies");
            assert(
                (indexes[i - 1] as u32) < (indexes[i] as u32),
                "real inputs must be strictly index-ordered",
            );
        }
    }
    Spent { nullifiers, is_dummy }
}

// Parent slot i holds index + 1 for a real input and 0 for a dummy, so index 0 and an empty slot stay distinct.
pub fn commit_parents<let N: u32>(indexes: [Field; N], is_dummy: [bool; N]) -> Field {
    let mut words = [PARENTS_LIST_DOMAIN; N + 1];
    for i in 0..N {
        words[i + 1] = if is_dummy[i] { 0 } else { indexes[i] + 1 };
    }
    Poseidon2::hash(words, N + 1)
}

#[test]
fn kat_dummy_nullifier() {
    assert(
        Poseidon2::hash([DUMMY_NF_DOMAIN, 0x1bad5eed], 2)
            == 0x1ea9c5f253c0169522d55441b5a10d7484fad3ab05a41da28fbbdf9c0a6f4a9a,
    );
}

#[test]
fn kat_commit_parents_separates_index_zero_from_dummy() {
    let real_zero = commit_parents([0, 5], [false, false]);
    let dummy_slot = commit_parents([0, 5], [true, false]);
    assert(real_zero != dummy_slot);
    assert(real_zero == Poseidon2::hash([PARENTS_LIST_DOMAIN, 1, 6], 3));
}
