use ::compliance_lib::exclusion::{assert_not_excluded, LowLeaf};

fn main(root: pub Field, x: Field, low: LowLeaf, low_index: Field, siblings: [Field; 32]) {
    assert_not_excluded(x, root, low, low_index, siblings);
}
