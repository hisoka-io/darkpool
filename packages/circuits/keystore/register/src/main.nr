mod tests;

use ::shared::keystore::{KS_DEPTH, register};
use std::embedded_curve_ops::EmbeddedCurvePoint;

// Public: slot, then old_root, new_root, new_leaf, spend_commit, recovery_commit. The contract requires
// old_root == its current root, which with the zero leaf proven here means the slot was empty.
fn main(
    slot: pub Field,
    path: [Field; KS_DEPTH],
    acc_secret: Field,
    nk_hash: Field,
    spend_key: EmbeddedCurvePoint,
    has_recovery: bool,
    recovery_key: EmbeddedCurvePoint,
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
