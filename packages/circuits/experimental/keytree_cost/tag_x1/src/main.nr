use keytree_parity::{PAY_TAG, tagged_hash};

fn main(view_x: [Field; 1], lane: [Field; 1], k: [Field; 1]) -> pub [Field; 1] {
    let mut tags = [0; 1];
    for i in 0..1 {
        tags[i] = tagged_hash(PAY_TAG, [view_x[i], lane[i], k[i]]);
    }
    tags
}
