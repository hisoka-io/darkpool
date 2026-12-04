use crate::sponge;
use crate::tags;

pub global NOTE_VERSION: Field = 1;
pub global NOTE_TYPE_SINGLE: Field = 0;
pub global NOTE_TYPE_GROUP: Field = 1;

// Payment-output parents: the first value pack_parents cannot produce, and it keeps word 1 of the packed
// ciphertext below 2^193.
pub global PARENTS_HIDDEN: Field = 18446744073709551616;

pub global TWO_POW_32: Field = 4294967296;
pub global TWO_POW_128: Field = 0x100000000000000000000000000000000;
pub global TWO_POW_232: Field = 0x10000000000000000000000000000000000000000000000000000000000;
pub global TWO_POW_240: Field = 0x1000000000000000000000000000000000000000000000000000000000000;

// The private input of every note. The leaf commits to it in two levels (see core and leaf below).
pub struct Note {
    pub note_version: Field,
    pub asset_id: Field,
    pub note_type: Field,
    pub conditions_hash: Field,
    pub value: u128,
    pub owner: Field,
    pub psi: Field,
    pub parents: Field,
    pub c_mint_x: Field,
}

// FROZEN widths: a field added to the core or the leaf moves every leaf, so the pin tests below fail first.
pub global CORE_WIDTH: u32 = 7;
pub global LEAF_WIDTH: u32 = 3;

impl Note {
    // FROZEN order. Asset and value stay outside the core so a partial note's core can be fixed before the pool
    // supplies them.
    pub fn core_preimage(self) -> [Field; CORE_WIDTH] {
        [
            self.note_version,
            self.note_type,
            self.conditions_hash,
            self.owner,
            self.psi,
            self.parents,
            self.c_mint_x,
        ]
    }

    pub fn core(self) -> Field {
        sponge::hash(tags::CORE, self.core_preimage())
    }

    pub fn leaf(self) -> Field {
        leaf_of(self.core(), self.asset_id, self.value)
    }

    // Words 0 and 1 of the ciphertext plaintext. Injective because asset_id < 2^232, value < 2^128 and
    // parents <= 2^64 for every note a circuit mints.
    pub fn packed_head(self) -> [Field; 2] {
        [
            self.asset_id + self.note_type * TWO_POW_232 + self.note_version * TWO_POW_240,
            (self.value as Field) + self.parents * TWO_POW_128,
        ]
    }
}

// leaf = H_LEAF([core, asset_id, value]), one permutation. The pool computes the same value when it completes a
// partial note, so it takes the core, never the note.
pub fn leaf_of(core: Field, asset_id: Field, value: u128) -> Field {
    sponge::hash(tags::LEAF, [core, asset_id, value as Field])
}

pub fn assert_valid_note_type(note_type: Field) {
    assert(
        (note_type == NOTE_TYPE_SINGLE) | (note_type == NOTE_TYPE_GROUP),
        "note_type not in {SINGLE, GROUP}",
    );
}

pub fn pack_parents(a: Field, b: Field) -> Field {
    a + b * TWO_POW_32
}

fn kat_note() -> Note {
    Note {
        note_version: 1,
        asset_id: 0x11234567890123456789012345678901234567890,
        note_type: 0,
        conditions_hash: 0,
        value: 100,
        owner: 0x11,
        psi: 0x22,
        parents: 0x400000002,
        c_mint_x: 0x33,
    }
}

#[test]
fn kat_core_leaf_and_head() {
    let note = kat_note();
    assert(note.core() == KAT_CORE);
    assert(note.leaf() == KAT_LEAF);
    let head = note.packed_head();
    assert(head[0] == 0x1000000000000000000011234567890123456789012345678901234567890);
    assert(head[1] == 0x40000000200000000000000000000000000000064);
}

// Asset fills the low 232 bits of word 0 and value the low 128 bits of word 1, with nothing else below them, so
// adding them to a head packed with both at zero gives the full head.
#[test]
fn asset_and_value_sit_alone_in_the_low_bits_of_words_0_and_1() {
    let note = kat_note();
    let mut empty = kat_note();
    empty.asset_id = 0;
    empty.value = 0;
    let full = note.packed_head();
    let head = empty.packed_head();
    assert(full[0] == head[0] + note.asset_id);
    assert(full[1] == head[1] + 100);
    assert(head[0] == TWO_POW_240);
    assert(head[1] == 0x400000002 * TWO_POW_128);
}

// The KAT core is the hash of exactly these seven words and the leaf of exactly these three: a field added to
// either preimage changes a width or a digest here.
#[test]
fn core_holds_seven_fields_and_leaf_three() {
    assert(CORE_WIDTH == 7);
    assert(LEAF_WIDTH == 3);
    let note = kat_note();
    assert(note.core() == sponge::hash(tags::CORE, [1, 0, 0, 0x11, 0x22, 0x400000002, 0x33]));
    assert(
        note.leaf()
            == sponge::hash(
                tags::LEAF,
                [KAT_CORE, 0x11234567890123456789012345678901234567890, 100],
            ),
    );
}

// A leaf, a core and an untagged arity-3 Merkle node never share a digest: their capacity words differ
// (3 * 2^64 + LEAF, 7 * 2^64 + CORE, 3 * 2^64). sponge::hash(0, x) is the node hash (sponge.nr pins it).
#[test]
fn leaf_never_equals_a_node_or_a_core() {
    let note = kat_note();
    let core = note.core();
    for level in 0..4 {
        let l = leaf_of(core, note.asset_id, level as u128);
        assert(l != sponge::hash(0, [core, note.asset_id, level as Field]));
        assert(
            l
                != sponge::hash(
                    tags::CORE,
                    [core, note.asset_id, level as Field, 0, 0, 0, 0],
                ),
        );
    }
    assert(note.leaf() != core);
    assert(leaf_of(1, 2, 3) != sponge::hash(0, [1, 2, 3]));
}

global KAT_CORE: Field = 0x15a902478071f70c9d4a62584831a0c955e50d6abc2570830179d8a5f4227ad4;
global KAT_LEAF: Field = 0x17eef6ad7d0372bddde44726362c8d7200746a5a3c3b38d52bae26eb8a65aabe;
