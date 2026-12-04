use keytree_parity::{PAY_TAG, tagged_hash};

fn main(view_x: [Field; 2], lane: [Field; 2], k: [Field; 2]) -> pub [Field; 2] {
    let mut tags = [0; 2];
    for i in 0..2 {
        tags[i] = tagged_hash(PAY_TAG, [view_x[i], lane[i], k[i]]);
    }
    tags
}
