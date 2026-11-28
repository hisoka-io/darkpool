use ecdh::Point;
use keystore_lib::{KS_DEPTH, Leaf, rotate};

// Public: chain_id, slot, now, op, then old_root, new_root, new_leaf and the new leaf's mutable fields (version,
// spend, recovery and pending commitments, pending eta), so any holder of the account statics can open it.
fn main(
    chain_id: pub Field,
    slot: pub Field,
    now: pub u64,
    op: pub u8,
    path: [Field; KS_DEPTH],
    leaf: Leaf,
    signer: Point,
    sig_r: Point,
    sig_z: Field,
    new_commit: Field,
) -> pub (Field, Field, Field, Field, Field, Field, Field, u64) {
    let m = rotate(
        chain_id,
        slot,
        now,
        op,
        path,
        leaf,
        signer,
        sig_r,
        sig_z,
        new_commit,
    );
    (
        m.old_root, m.new_root, m.leaf_hash, m.leaf.version, m.leaf.spend_commit,
        m.leaf.recovery_commit, m.leaf.pending_commit, m.leaf.pending_eta,
    )
}

mod kat_tests;
