use ::compliance_lib::exclusion::{assert_not_excluded, ExclLeaf};

fn main(
    root: pub Field,
    x: [Field; 2],
    ripe_epoch: [u64; 2],
    leaf: [ExclLeaf; 2],
    index: [Field; 2],
    siblings: [[Field; 20]; 2],
) {
    for i in 0..2 {
        assert_not_excluded(x[i], ripe_epoch[i], root, leaf[i], index[i], siblings[i]);
    }
}
