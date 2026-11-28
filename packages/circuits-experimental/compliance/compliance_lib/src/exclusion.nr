// Fixed-depth indexed Merkle exclusion check, after the indexed Merkle tree of the Aztec protocol specs (Sealance's
// adjacent-leaf freeze list uses the same bracket). Each leaf stores the epoch its value was flagged in, so a flag
// binds only notes still unripe at that epoch: x passes iff it is absent, or listed with flag_epoch > ripe_epoch.
// A list whose epochs are all 0 is plain non-membership. The depth is the array length, so no proof can pick a
// shorter path. Leaf and node hashes are separated: leaf = Poseidon2(EXCL_LEAF_DOMAIN, value, next_value,
// flag_epoch), node at height h = Poseidon2(left, right, h); an empty slot is 0.
// TS twin: packages/wallets/src/experimental/exclusion/indexedTree.ts.
use poseidon::poseidon2::Poseidon2;

// keccak256("hisoka.excl.leaf.v1") % BN254_Fr
pub global EXCL_LEAF_DOMAIN: Field =
    0x1bfbf47e6b7c0ef623c5eb210f2e71805a36007a5c6e96461d1459c988d5c034;

pub struct ExclLeaf {
    pub value: Field,
    pub next_value: Field,
    pub flag_epoch: u64,
}

pub fn leaf_hash(l: ExclLeaf) -> Field {
    Poseidon2::hash(
        [EXCL_LEAF_DOMAIN, l.value, l.next_value, l.flag_epoch as Field],
        4,
    )
}

pub fn root_from_path<let D: u32>(leaf: Field, index: Field, siblings: [Field; D]) -> Field {
    let bits: [bool; D] = index.to_le_bits();
    let mut cur = leaf;
    for i in 0..D {
        let s = siblings[i];
        let (l, r) = if bits[i] { (s, cur) } else { (cur, s) };
        cur = Poseidon2::hash([l, r, (i + 1) as Field], 3);
    }
    cur
}

// `leaf` is x's own leaf when x is listed, its predecessor otherwise. Field::lt compares canonical integers over
// the full field, so the bracket stays sound for values near p.
pub fn assert_not_excluded<let D: u32>(
    x: Field,
    ripe_epoch: u64,
    root: Field,
    leaf: ExclLeaf,
    index: Field,
    siblings: [Field; D],
) {
    assert(x != 0, "excluded value must be non-zero");
    if leaf.value == x {
        assert(ripe_epoch < leaf.flag_epoch, "value flagged before it ripened");
    } else {
        assert(leaf.value.lt(x), "low leaf must sit below the value");
        assert(
            (leaf.next_value == 0) | x.lt(leaf.next_value),
            "value is listed or the low leaf is not its predecessor",
        );
    }
    assert(root_from_path(leaf_hash(leaf), index, siblings) == root, "leaf not in the root");
}

pub mod kat {
    use super::ExclLeaf;
    use poseidon::poseidon2::Poseidon2;

    pub global DEPTH: u32 = 20;
    // Depth-20 tree, sentinel then inserts (10, epoch 100), (5, epoch 50), (20, epoch 0) (TS IndexedExclusionTree).
    pub global ROOT: Field = 0x18366c852ae5261fa656b4b68804a2910e3dbfef25dc5c21f07428b292a061d8;
    pub global EMPTY_ROOT: Field =
        0x100d0c2cc1379920fb3eeb79dec9b4d8b169b1694f737d67da935879fe7406ba;
    pub global LEAF_0_5: Field = 0x1c4f9a8a322331095228560a47faa741ee18d4154d9833d39d8fa7681c031409;
    pub global LEAF_10_20: Field =
        0x19a59332f35cc3c5a9862dde9418bba202e9ae23db45dcce96e2a14117fc1d91;
    pub global LEAF_5_10: Field =
        0x16102c7ccc7149bf5363209851cd0f03df041562d7812df621b6413d5b1d9157;
    pub global LEAF_20_0: Field =
        0x09894d5f287b8fdec8220e48c9c03a2450d97581d0a43464ce419b2eef2e70e6;
    pub global NODE_0_1: Field = 0x2c6e50a9a9efe3d3bea9fd9603a59942a195392c53b59db6ba3e7fd13707cb31;
    pub global NODE_2_3: Field = 0x1a684530c457dfff917627dd496361cc8adfb0312ab380dddd2ae538dbd2604b;

    pub fn zeros<let D: u32>() -> [Field; D] {
        let mut z = [0; D];
        for h in 1..D {
            z[h] = Poseidon2::hash([z[h - 1], z[h - 1], h as Field], 3);
        }
        z
    }

    pub fn siblings(s0: Field, s1: Field) -> [Field; DEPTH] {
        let mut s = zeros::<DEPTH>();
        s[0] = s0;
        s[1] = s1;
        s
    }

    pub fn leaf_5() -> ExclLeaf {
        ExclLeaf { value: 5, next_value: 10, flag_epoch: 50 }
    }

    pub fn leaf_10() -> ExclLeaf {
        ExclLeaf { value: 10, next_value: 20, flag_epoch: 100 }
    }

    pub fn leaf_20() -> ExclLeaf {
        ExclLeaf { value: 20, next_value: 0, flag_epoch: 0 }
    }

    pub fn path_5() -> [Field; DEPTH] {
        siblings(LEAF_20_0, NODE_0_1)
    }

    pub fn path_10() -> [Field; DEPTH] {
        siblings(LEAF_0_5, NODE_2_3)
    }

    pub fn path_20() -> [Field; DEPTH] {
        siblings(LEAF_5_10, NODE_0_1)
    }
}

#[test]
fn kat_zero_chain_matches_ts() {
    let z = kat::zeros::<21>();
    assert(z[1] == 0x0432d99b5879115356b80eb5c2a8bfc2d418948bfa9e5a5e38c44efc7370595c);
    assert(z[19] == 0x1d5f4ba39849729e8403a7927e73f7ecac3186312904b79217d7b0ee544e967b);
    assert(z[20] == 0x03cabc061772b7554a942717041dd27df9676dfa16817a107c4c5e425651178e);
}

#[test]
fn kat_empty_tree_root_matches_ts() {
    let sentinel = leaf_hash(ExclLeaf { value: 0, next_value: 0, flag_epoch: 0 });
    assert(root_from_path(sentinel, 0, kat::zeros::<kat::DEPTH>()) == kat::EMPTY_ROOT);
}

#[test]
fn accept_gap_between_listed_values() {
    assert_not_excluded(7, 1000, kat::ROOT, kat::leaf_5(), 2, kat::path_5());
}

#[test]
fn accept_value_above_the_largest() {
    assert_not_excluded(25, 1000, kat::ROOT, kat::leaf_20(), 3, kat::path_20());
}

#[test]
fn accept_value_near_the_modulus() {
    assert_not_excluded(-1, 1000, kat::ROOT, kat::leaf_20(), 3, kat::path_20());
}

#[test]
fn accept_value_flagged_after_it_ripened() {
    assert_not_excluded(10, 99, kat::ROOT, kat::leaf_10(), 1, kat::path_10());
}

#[test(should_fail_with = "value flagged before it ripened")]
fn reject_value_flagged_in_its_ripe_epoch() {
    assert_not_excluded(10, 100, kat::ROOT, kat::leaf_10(), 1, kat::path_10());
}

#[test(should_fail_with = "value flagged before it ripened")]
fn reject_value_flagged_while_unripe() {
    assert_not_excluded(10, 150, kat::ROOT, kat::leaf_10(), 1, kat::path_10());
}

#[test(should_fail_with = "value flagged before it ripened")]
fn reject_value_on_an_epoch_zero_list_whatever_its_ripe_epoch() {
    assert_not_excluded(20, 0, kat::ROOT, kat::leaf_20(), 3, kat::path_20());
}

#[test(should_fail_with = "leaf not in the root")]
fn reject_listed_value_with_a_forged_later_epoch() {
    let forged = ExclLeaf { value: 10, next_value: 20, flag_epoch: 1000 };
    assert_not_excluded(10, 150, kat::ROOT, forged, 1, kat::path_10());
}

#[test(should_fail_with = "excluded value must be non-zero")]
fn reject_zero_value() {
    let sentinel = ExclLeaf { value: 0, next_value: 5, flag_epoch: 0 };
    assert_not_excluded(
        0,
        1000,
        kat::ROOT,
        sentinel,
        0,
        kat::siblings(kat::LEAF_10_20, kat::NODE_2_3),
    );
}

#[test(should_fail_with = "low leaf must sit below the value")]
fn reject_low_leaf_above_the_value() {
    assert_not_excluded(7, 1000, kat::ROOT, kat::leaf_10(), 1, kat::path_10());
}

#[test(should_fail_with = "value is listed or the low leaf is not its predecessor")]
fn reject_listed_value_through_its_predecessor() {
    assert_not_excluded(10, 99, kat::ROOT, kat::leaf_5(), 2, kat::path_5());
}

#[test(should_fail_with = "value is listed or the low leaf is not its predecessor")]
fn reject_skipping_a_listed_value() {
    assert_not_excluded(15, 1000, kat::ROOT, kat::leaf_5(), 2, kat::path_5());
}

#[test(should_fail_with = "leaf not in the root")]
fn reject_forged_low_leaf() {
    let forged = ExclLeaf { value: 5, next_value: 0, flag_epoch: 50 };
    assert_not_excluded(15, 1000, kat::ROOT, forged, 2, kat::path_5());
}

#[test(should_fail_with = "leaf not in the root")]
fn reject_wrong_index() {
    assert_not_excluded(7, 1000, kat::ROOT, kat::leaf_5(), 3, kat::path_5());
}

#[test(should_fail_with = "leaf not in the root")]
fn reject_other_root() {
    assert_not_excluded(7, 1000, kat::EMPTY_ROOT, kat::leaf_5(), 2, kat::path_5());
}

#[test(should_fail)]
fn reject_index_beyond_depth() {
    assert_not_excluded(
        7,
        1000,
        kat::ROOT,
        kat::leaf_5(),
        2 + 1048576,
        kat::path_5(),
    );
}
