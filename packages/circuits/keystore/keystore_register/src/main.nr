use ecdh::Point;
use keystore_lib::{KS_DEPTH, register};

// Public: slot, then old_root, new_root, new_leaf, spend_commit, recovery_commit. The contract requires
// old_root == its current root, which with the zero leaf proven here means the slot was empty.
fn main(
    slot: pub Field,
    path: [Field; KS_DEPTH],
    acc_secret: Field,
    nk_hash: Field,
    spend_key: Point,
    has_recovery: bool,
    recovery_key: Point,
) -> pub (Field, Field, Field, Field, Field) {
    let r = register(
        slot,
        path,
        acc_secret,
        nk_hash,
        spend_key,
        has_recovery,
        recovery_key,
    );
    (r.old_root, r.new_root, r.leaf_hash, r.leaf.spend_commit, r.leaf.recovery_commit)
}

mod kat_tests;
