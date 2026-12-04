use crate::sponge;
use crate::tags;

pub global NOTE_VERSION: Field = 2;
pub global NOTE_TYPE_SINGLE: Field = 0;
pub global NOTE_TYPE_GROUP: Field = 1;

// Payment-output parents: the first value pack_parents cannot produce, and it keeps word 1 of the packed
// ciphertext below 2^193.
pub global PARENTS_HIDDEN: Field = 18446744073709551616;

pub global TWO_POW_32: Field = 4294967296;
pub global TWO_POW_128: Field = 0x100000000000000000000000000000000;
pub global TWO_POW_232: Field = 0x10000000000000000000000000000000000000000000000000000000000;
pub global TWO_POW_240: Field = 0x1000000000000000000000000000000000000000000000000000000000000;

// FROZEN field order: this tuple is the leaf preimage of every v2 note.
pub struct NoteV2 {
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

impl NoteV2 {
    pub fn leaf(self) -> Field {
        sponge::hash(
            tags::LEAF,
            [
                self.note_version,
                self.asset_id,
                self.note_type,
                self.conditions_hash,
                self.value as Field,
                self.owner,
                self.psi,
                self.parents,
                self.c_mint_x,
            ],
        )
    }

    // Words 0 and 1 of the ciphertext plaintext. Injective because asset_id < 2^232, value < 2^128 and
    // parents <= 2^64 for every note a v2 circuit mints.
    pub fn packed_head(self) -> [Field; 2] {
        [
            self.asset_id + self.note_type * TWO_POW_232 + self.note_version * TWO_POW_240,
            (self.value as Field) + self.parents * TWO_POW_128,
        ]
    }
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

#[test]
fn kat_leaf_and_head() {
    let note = NoteV2 {
        note_version: 2,
        asset_id: 0x11234567890123456789012345678901234567890,
        note_type: 0,
        conditions_hash: 0,
        value: 100,
        owner: 0x11,
        psi: 0x22,
        parents: 0x400000002,
        c_mint_x: 0x33,
    };
    assert(note.leaf() == KAT_LEAF);
    let head = note.packed_head();
    assert(head[0] == 0x2000000000000000000011234567890123456789012345678901234567890);
    assert(head[1] == 0x40000000200000000000000000000000000000064);
}

global KAT_LEAF: Field = 0x2d36196d70caa0a257a542a15cc0643ff5af79417662a7ae9f1d948ada516661;
