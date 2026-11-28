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
// keccak256("hisoka.parents_list_enc.v1") % BN254_Fr
pub global PARENTS_LIST_ENC_DOMAIN: Field =
    0x069da28adcccfdd062da2a07b312fc1cd92ffea6034188bc1bead7312a5779c1;
// A slot holds index + 1 <= 2^32, so 33 bits; seven slots fill 231 of a word's 253 safe bits.
pub global PARENT_SLOT_BITS: u32 = 33;
pub global PARENT_SLOTS_PER_WORD: u32 = 7;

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
pub fn parent_slots<let N: u32>(indexes: [Field; N], is_dummy: [bool; N]) -> [Field; N] {
    let mut slots = [0; N];
    for i in 0..N {
        slots[i] = if is_dummy[i] { 0 } else { indexes[i] + 1 };
    }
    slots
}

pub fn commit_parents<let N: u32>(indexes: [Field; N], is_dummy: [bool; N]) -> Field {
    let slots = parent_slots(indexes, is_dummy);
    let mut words = [PARENTS_LIST_DOMAIN; N + 1];
    for i in 0..N {
        words[i + 1] = slots[i];
    }
    Poseidon2::hash(words, N + 1)
}

// The consumed index list, packed 33 bits per slot and stream-encrypted under the output note's psi, so the owner
// and compliance (who both recover psi from the CEK) can read the parents that commit_parents only hashes. Callers
// must pass indexes already range-bound to 32 bits (spend_same_owner does), which keeps the packing injective.
pub fn encrypt_parents_list<let N: u32, let W: u32>(
    indexes: [Field; N],
    is_dummy: [bool; N],
    psi: Field,
) -> [Field; W] {
    assert(W * PARENT_SLOTS_PER_WORD >= N, "parents list needs more words");
    assert((W - 1) * PARENT_SLOTS_PER_WORD < N, "parents list has a spare word");
    let slots = parent_slots(indexes, is_dummy);
    let mut words = [0; W];
    let mut shift: Field = 1;
    for i in 0..N {
        if i % PARENT_SLOTS_PER_WORD == 0 {
            shift = 1;
        }
        let w = i / PARENT_SLOTS_PER_WORD;
        words[w] += slots[i] * shift;
        shift *= 2.pow_32(PARENT_SLOT_BITS as Field);
    }
    let mut ciphertext = [0; W];
    for w in 0..W {
        ciphertext[w] = words[w] + Poseidon2::hash([psi, PARENTS_LIST_ENC_DOMAIN, w as Field], 3);
    }
    ciphertext
}

pub fn decrypt_parents_list<let N: u32, let W: u32>(
    ciphertext: [Field; W],
    psi: Field,
) -> [Field; N] {
    let mut slots = [0; N];
    for w in 0..W {
        let word = ciphertext[w] - Poseidon2::hash([psi, PARENTS_LIST_ENC_DOMAIN, w as Field], 3);
        let bits: [bool; 254] = word.to_le_bits();
        for j in 0..PARENT_SLOTS_PER_WORD {
            let i = w * PARENT_SLOTS_PER_WORD + j;
            if i < N {
                let mut slot: Field = 0;
                let mut bit_value: Field = 1;
                for b in 0..PARENT_SLOT_BITS {
                    slot += (bits[j * PARENT_SLOT_BITS + b] as Field) * bit_value;
                    bit_value *= 2;
                }
                slots[i] = slot;
            }
        }
    }
    slots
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

#[test]
fn test_parents_list_roundtrip_at_the_slot_bounds() {
    let indexes = [0xffffffff, 0, 7, 0xfffffffe, 3, 9, 11, 12, 0xffffffff];
    let is_dummy = [false, false, false, false, true, false, false, false, false];
    let ct: [Field; 2] = encrypt_parents_list(indexes, is_dummy, 0x5151);
    let slots: [Field; 9] = decrypt_parents_list(ct, 0x5151);
    assert(slots == parent_slots(indexes, is_dummy));
    assert(slots[0] == 0x100000000);
    assert(slots[4] == 0);
}

#[test]
fn kat_parents_list_ciphertext() {
    let mut indexes = [0; 16];
    indexes[1] = 1;
    let mut is_dummy = [true; 16];
    is_dummy[0] = false;
    is_dummy[1] = false;
    let ct: [Field; 3] = encrypt_parents_list(indexes, is_dummy, 0x5151);
    // Word 0 packs slots 1 and 2 as 1 + 2 * 2^33; words 1 and 2 are empty, so they are the bare keystream.
    assert(
        ct[0] - 0x1c761c0c9e0de7170cc7140d6b39da50f5e5c9b78b6b23b647a8b926140d3f59 == 0x400000001,
    );
    assert(ct[0] == 0x1c761c0c9e0de7170cc7140d6b39da50f5e5c9b78b6b23b647a8b92a140d3f5a);
    assert(ct[1] == 0x2446a09554ce46e67c335e3c60dd9229f7747ae4f6ecfff65198c128ad7ef7c2);
    assert(ct[2] == 0x0f28796bb1f355dcd83097c9d590e3ca96fed96f0f97fda2970339d67bd60cd9);
}
