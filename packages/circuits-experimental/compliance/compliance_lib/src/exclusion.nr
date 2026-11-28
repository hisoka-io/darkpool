// Fixed-depth indexed Merkle non-membership (after Aztec's indexed nullifier tree; Sealance's adjacent-leaf freeze
// list uses the same bracket). The depth is the array length, so no proof can pick a shorter path. Leaf and node
// hashes are separated: leaf = Poseidon2(EXCL_LEAF_DOMAIN, value, next_value), node at height h =
// Poseidon2(left, right, h); an empty slot is 0. TS twin: packages/wallets/src/experimental/exclusion/indexedTree.ts.
use poseidon::poseidon2::Poseidon2;

// keccak256("hisoka.excl.leaf.v1") % BN254_Fr
pub global EXCL_LEAF_DOMAIN: Field =
    0x1bfbf47e6b7c0ef623c5eb210f2e71805a36007a5c6e96461d1459c988d5c034;

pub struct LowLeaf {
    pub value: Field,
    pub next_value: Field,
}

pub fn leaf_hash(l: LowLeaf) -> Field {
    Poseidon2::hash([EXCL_LEAF_DOMAIN, l.value, l.next_value], 3)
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

// Field::lt compares canonical integers over the full field, so the bracket stays sound for values near p.
pub fn assert_not_excluded<let D: u32>(
    x: Field,
    root: Field,
    low: LowLeaf,
    low_index: Field,
    siblings: [Field; D],
) {
    assert(low.value.lt(x), "low leaf must sit below the value");
    assert(
        (low.next_value == 0) | x.lt(low.next_value),
        "value is listed or the low leaf is not its predecessor",
    );
    assert(root_from_path(leaf_hash(low), low_index, siblings) == root, "low leaf not in the root");
}

pub mod kat {
    use super::LowLeaf;
    use poseidon::poseidon2::Poseidon2;

    pub global DEPTH: u32 = 20;
    // Depth-20 tree, sentinel then inserts 10, 5, 20 (TS IndexedExclusionTree).
    pub global ROOT: Field = 0x2afde301cfaec647b0d337647f270d650dc79cfbc574b968c2a51131232df8b4;
    pub global EMPTY_ROOT: Field =
        0x1dc91e62541efeed787811b8bc2d220d9a95d7a4aa2e279518b5afc87c7aca94;
    pub global NODE_0_1: Field = 0x0bf4b19e01f576bd417bd74485d3a5c555878ffee6ff411255c807afc6ab25ec;
    pub global LEAF_10_20: Field =
        0x2f243a7e458470a6593a1295587613f2144eb270024e57ecdae0716d10f28472;
    pub global LEAF_5_10: Field =
        0x2fd2e30cc4e8759ac684c27e670e773f4e2cdd332af71828dafedc338bd91a7f;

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

    pub fn low_5() -> LowLeaf {
        LowLeaf { value: 5, next_value: 10 }
    }

    pub fn low_20() -> LowLeaf {
        LowLeaf { value: 20, next_value: 0 }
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
    let sentinel = leaf_hash(LowLeaf { value: 0, next_value: 0 });
    assert(root_from_path(sentinel, 0, kat::zeros::<kat::DEPTH>()) == kat::EMPTY_ROOT);
}

#[test]
fn accept_gap_between_listed_values() {
    assert_not_excluded(
        7,
        kat::ROOT,
        kat::low_5(),
        2,
        kat::siblings(kat::LEAF_10_20, kat::NODE_0_1),
    );
}

#[test]
fn accept_value_above_the_largest() {
    assert_not_excluded(
        25,
        kat::ROOT,
        kat::low_20(),
        3,
        kat::siblings(kat::LEAF_5_10, kat::NODE_0_1),
    );
}

#[test]
fn accept_value_near_the_modulus() {
    assert_not_excluded(
        -1,
        kat::ROOT,
        kat::low_20(),
        3,
        kat::siblings(kat::LEAF_5_10, kat::NODE_0_1),
    );
}

#[test(should_fail_with = "low leaf must sit below the value")]
fn reject_listed_value_as_its_own_low_leaf() {
    let low = LowLeaf { value: 10, next_value: 20 };
    assert_not_excluded(
        10,
        kat::ROOT,
        low,
        1,
        kat::siblings(kat::LEAF_5_10, kat::NODE_0_1),
    );
}

#[test(should_fail_with = "value is listed or the low leaf is not its predecessor")]
fn reject_listed_value_through_its_predecessor() {
    assert_not_excluded(
        10,
        kat::ROOT,
        kat::low_5(),
        2,
        kat::siblings(kat::LEAF_10_20, kat::NODE_0_1),
    );
}

#[test(should_fail_with = "value is listed or the low leaf is not its predecessor")]
fn reject_skipping_a_listed_value() {
    assert_not_excluded(
        15,
        kat::ROOT,
        kat::low_5(),
        2,
        kat::siblings(kat::LEAF_10_20, kat::NODE_0_1),
    );
}

#[test(should_fail_with = "low leaf not in the root")]
fn reject_forged_low_leaf() {
    let forged = LowLeaf { value: 5, next_value: 0 };
    assert_not_excluded(
        15,
        kat::ROOT,
        forged,
        2,
        kat::siblings(kat::LEAF_10_20, kat::NODE_0_1),
    );
}

#[test(should_fail_with = "low leaf not in the root")]
fn reject_wrong_index() {
    assert_not_excluded(
        7,
        kat::ROOT,
        kat::low_5(),
        3,
        kat::siblings(kat::LEAF_10_20, kat::NODE_0_1),
    );
}

#[test(should_fail_with = "low leaf not in the root")]
fn reject_other_root() {
    assert_not_excluded(
        7,
        kat::EMPTY_ROOT,
        kat::low_5(),
        2,
        kat::siblings(kat::LEAF_10_20, kat::NODE_0_1),
    );
}

#[test(should_fail)]
fn reject_index_beyond_depth() {
    assert_not_excluded(
        7,
        kat::ROOT,
        kat::low_5(),
        2 + 1048576,
        kat::siblings(kat::LEAF_10_20, kat::NODE_0_1),
    );
}
