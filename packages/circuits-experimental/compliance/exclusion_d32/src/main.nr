use ::compliance_lib::exclusion::{assert_not_excluded, ExclLeaf};

fn main(
    root: pub Field,
    x: Field,
    ripe_epoch: u64,
    leaf: ExclLeaf,
    index: Field,
    siblings: [Field; 32],
) {
    assert_not_excluded(x, ripe_epoch, root, leaf, index, siblings);
}
