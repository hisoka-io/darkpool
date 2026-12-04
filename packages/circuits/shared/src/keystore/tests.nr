use crate::sponge;
use super::{EMPTY_ROOT, KS_DEPTH, sparse_root};

fn zero_path() -> [Field; KS_DEPTH] {
    let mut z = [0; KS_DEPTH];
    let mut cur = 0;
    for i in 0..KS_DEPTH {
        z[i] = cur;
        cur = sponge::hash(0, [cur, cur, i as Field]);
    }
    z
}

#[test]
fn empty_root_matches_the_pinned_constant() {
    assert(sparse_root(0, 0, zero_path()) == EMPTY_ROOT);
    assert(sparse_root(0, 0xfffff, zero_path()) == EMPTY_ROOT);
}
