use ::compliance_lib::exclusion::{assert_not_excluded, LowLeaf};

fn main(
    root: pub Field,
    x: [Field; 2],
    low: [LowLeaf; 2],
    low_index: [Field; 2],
    siblings: [[Field; 20]; 2],
) {
    for i in 0..2 {
        assert_not_excluded(x[i], root, low[i], low_index[i], siblings[i]);
    }
}
