use crate::domains::PSI_DOMAIN;
use poseidon::poseidon2::Poseidon2;

pub global TWO_POW_32: Field = 4294967296;

pub global NOTE_VERSION: Field = 1;
pub global NOTE_TYPE_STANDARD: Field = 0;
pub global NOTE_TYPE_MULTISIG: Field = 1;
pub global NOTE_TYPE_CONDITIONAL: Field = 2;

// Transfer-memo parents sentinel = BN254_Fr - 1; being >= 2^64 it hides the sender's leaf index.
pub global PARENTS_HIDDEN: Field =
    0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000000;

// A note_type outside the enabled set commits to a leaf no circuit consumes (silent burn).
pub fn assert_valid_note_type(note_type: Field) {
    assert(
        (note_type == NOTE_TYPE_STANDARD) | (note_type == NOTE_TYPE_MULTISIG),
        "note_type not in {STANDARD, MULTISIG}",
    );
}

pub fn assert_asset_id(asset_id: Field) {
    let _: [u8; 20] = asset_id.to_be_bytes();
}

pub struct Parent {
    pub leaf_index: u32,
}

// FROZEN field order: this tuple IS the leaf preimage, so any reordering changes every commitment ever minted.
pub struct Note {
    pub note_version: Field,
    pub asset_id: Field,
    pub note_type: Field,
    pub conditions_hash: Field,
    pub value: u128,
    pub owner: Field,
    pub psi: Field,
    pub parents: Field,
}

impl Note {
    // Byte-identical to the TS `leaf`.
    pub fn leaf(self) -> Field {
        Poseidon2::hash(
            [
                self.note_version,
                self.asset_id,
                self.note_type,
                self.conditions_hash,
                self.value as Field,
                self.owner,
                self.psi,
                self.parents,
            ],
            8,
        )
    }
}

pub fn pack_parents(parents: [Parent; 2]) -> Field {
    (parents[0].leaf_index as Field) + (parents[1].leaf_index as Field) * TWO_POW_32
}

pub fn unpack_parents(packed: Field) -> [Parent; 2] {
    let bytes: [u8; 32] = packed.to_le_bytes();
    for i in 8..32 {
        assert(bytes[i] == 0, "packed parents exceeds 2^64");
    }
    [Parent { leaf_index: u32_from_le(bytes, 0) }, Parent { leaf_index: u32_from_le(bytes, 4) }]
}

// Width assert, then cast: an over-wide index fails instead of wrapping mod 2^32, and the compiler drops the
// cast's full-field decomposition once the range is asserted.
pub fn leaf_index_u32(index: Field) -> u32 {
    index.assert_max_bit_size::<32>();
    index as u32
}

// indexes MUST be the same witnesses verify_spend feeds the nullifier/membership proof, else parents forge.
pub fn assert_parents_bound(note: Note, indexes: [Field; 2]) {
    let expected = pack_parents([
        Parent { leaf_index: leaf_index_u32(indexes[0]) },
        Parent { leaf_index: leaf_index_u32(indexes[1]) },
    ]);
    assert(note.parents == expected, "output parents not bound to consumed inputs");
}

fn u32_from_le(bytes: [u8; 32], offset: u32) -> u32 {
    (bytes[offset] as u32)
        + (bytes[offset + 1] as u32) * 256
        + (bytes[offset + 2] as u32) * 65536
        + (bytes[offset + 3] as u32) * 16777216
}

#[test]
fn kat_leaf_fully_populated() {
    let cek = 0x1fbbfa289c50b7ded032c85e5faa8b3790afc2fd059fd3d299294ff879a08bda;
    let note_psi = Poseidon2::hash([cek, PSI_DOMAIN], 2);
    let note = Note {
        note_version: 1,
        asset_id: 0x1234567890123456789012345678901234567890,
        note_type: 0,
        conditions_hash: 0,
        value: 100,
        owner: 0x0bb44e077410f254c45a30b25976ce465e83511d7fda88f26e1296c6978eaf27,
        psi: note_psi,
        parents: 0,
    };
    assert(note.leaf() == 0x1bcd07739b701ccbd05dfb11bb4aaa428b200b37a7cbdc49d575b281b88930cc);
}

#[test]
fn kat_pack_unpack_parents() {
    let parents = [Parent { leaf_index: 2 }, Parent { leaf_index: 4 }];
    let packed = pack_parents(parents);
    assert(packed == 0x400000002);

    let unpacked = unpack_parents(packed);
    assert(unpacked[0].leaf_index == 2);
    assert(unpacked[1].leaf_index == 4);
}

#[test]
fn kat_deposit_parents_zero() {
    let parents = [Parent { leaf_index: 0 }, Parent { leaf_index: 0 }];
    assert(pack_parents(parents) == 0);

    let unpacked = unpack_parents(0);
    assert(unpacked[0].leaf_index == 0);
    assert(unpacked[1].leaf_index == 0);
}

#[test]
fn kat_max_u32_boundary() {
    let parents = [Parent { leaf_index: 0xffffffff }, Parent { leaf_index: 0xffffffff }];
    let packed = pack_parents(parents);
    assert(packed == 0xffffffffffffffff);
    let unpacked = unpack_parents(packed);
    assert(unpacked[0].leaf_index == 0xffffffff);
    assert(unpacked[1].leaf_index == 0xffffffff);
}

#[test(should_fail_with = "packed parents exceeds 2^64")]
fn audit_unpack_parents_overflow() {
    let _ = unpack_parents(0x10000000000000000);
}

#[test]
fn kat_leaf_index_u32_max() {
    assert(leaf_index_u32(0xffffffff) == 0xffffffff);
}

#[test(should_fail_with = "call to assert_max_bit_size")]
fn audit_leaf_index_u32_rejects_over_wide() {
    let _ = leaf_index_u32(0x100000000);
}

// A bare `as u32` wraps 2^32 + 1 to 1 and would bind these parents to an index no tree holds.
#[test(should_fail_with = "call to assert_max_bit_size")]
fn audit_parents_bound_rejects_over_wide_index() {
    let mut note = crate::test_fixtures::fixture_note();
    note.parents = 1;
    assert_parents_bound(note, [0x100000001, 0]);
}
