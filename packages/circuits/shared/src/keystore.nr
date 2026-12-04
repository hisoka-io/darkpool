//! Keystore accounts: an account owner commits to an account, and the account's spend authority lives in that
//! account's leaf of a fixed-depth sparse keystore tree. A mutation rewrites the leaf in place, so a key rotates
//! without moving a note. The account-plus-keystore shape follows Privacy Pools v2 (0xbow-io/privacy-pools-v2-monorepo
//! at 61fac03, packages/contracts/src/contracts/Keystore.sol); the timelock, the recovery key and proof-driven
//! (private) mutation are additions.
//!
//! Invariants the circuits rely on:
//! - account_id commits to its slot (written once, by `register`) and every mutation copies account_id and nk_hash
//!   from the old leaf, so an account has one leaf position and one base nullifier point forever.
//! - version grows by one per mutation, so a slot never holds the same leaf twice and a root never repeats.
//! - every mutation publishes the leaf's mutable fields, so whoever holds the account statics (account_id, nk_hash)
//!   can open the current leaf without knowing a key someone else scheduled.
use crate::grumpkin;
use crate::sponge;
use crate::tags;
use std::embedded_curve_ops::EmbeddedCurvePoint;

pub global KS_DEPTH: u32 = 20;

// A scheduled spend key, whether the live spend key or the recovery key scheduled it, takes over from the stored key
// this long after it is scheduled (48 h). The hand-over overlaps: Keystore.sol's time bounds let the scheduled key
// spend from eta - 15 min and the stored key until eta + W.
pub global ROTATION_DELAY: u64 = 172800;

pub global OP_SCHEDULE: u8 = 0;
pub global OP_RECOVER: u8 = 1;
pub global OP_CANCEL: u8 = 2;
pub global OP_SET_RECOVERY: u8 = 3;

// Root of the empty tree: z_0 = 0, z_(i+1) = node(z_i, z_i, i), EMPTY_ROOT = z_20. The node is the note tree's
// untagged Poseidon2([left, right, level]); a keystore leaf is a tagged hash, so no leaf equals a node.
pub global EMPTY_ROOT: Field = 0x16c0adee9d5bf5bf207a2a661b1e17b61c21079db759db2db4981ceeffc711e4;

pub struct Leaf {
    pub account_id: Field,
    // x of the account's base nullifier point NK; an address of the account carries NK + rn_d * G.
    pub nk_hash: Field,
    pub version: Field,
    pub spend_commit: Field,
    pub recovery_commit: Field,
    // pending_commit == 0 exactly when nothing is scheduled; pending_eta is then 0 too.
    pub pending_commit: Field,
    pub pending_eta: u64,
}

impl Leaf {
    pub fn hash(self) -> Field {
        sponge::hash(
            tags::KS_LEAF,
            [
                self.account_id,
                self.nk_hash,
                self.version,
                self.spend_commit,
                self.recovery_commit,
                self.pending_commit,
                self.pending_eta as Field,
            ],
        )
    }

    pub fn pending_live(self, now: u64) -> bool {
        (self.pending_commit != 0) & (now >= self.pending_eta)
    }

    /// The commitment of the one key that may spend at `now`: the scheduled key from its eta on, else the stored key.
    pub fn live_spend_commit(self, now: u64) -> Field {
        if self.pending_live(now) {
            self.pending_commit
        } else {
            self.spend_commit
        }
    }
}

pub fn account_id(slot: Field, acc_secret: Field) -> Field {
    sponge::hash(tags::KS_ACCOUNT, [slot, acc_secret])
}

/// Key commitments are salted with account_id: one guardian group or reused key never links two accounts' events.
pub fn key_commit(account_id: Field, key: EmbeddedCurvePoint) -> Field {
    sponge::hash(tags::KS_KEY, [account_id, key.x, key.y])
}

pub fn recovery_commit(account_id: Field, key: EmbeddedCurvePoint) -> Field {
    sponge::hash(tags::KS_RECOVERY, [account_id, key.x, key.y])
}

/// Fixed-depth sparse binary tree, empty leaf 0, level bound into every node like the note tree.
pub fn sparse_root(leaf: Field, slot: Field, siblings: [Field; KS_DEPTH]) -> Field {
    // to_le_bits range-checks slot < 2^KS_DEPTH, so a slot has exactly one path.
    let bits: [bool; KS_DEPTH] = slot.to_le_bits();
    let mut current = leaf;
    for i in 0..KS_DEPTH {
        let b = bits[i] as Field;
        let left = current + b * (siblings[i] - current);
        let right = current + siblings[i] - left;
        current = sponge::hash(0, [left, right, i as Field]);
    }
    current
}

/// The message a mutation's signer signs. It binds the transition (old and new leaf), not the root, so a guardian
/// signature survives other accounts' mutations and only the proof is redone; version makes it single-use.
pub fn action_message(
    chain_id: Field,
    op: u8,
    slot: Field,
    old_leaf: Field,
    new_leaf: Field,
) -> Field {
    sponge::hash(
        tags::MSG_KEYSTORE,
        [chain_id, op as Field, slot, old_leaf, new_leaf],
    )
}

pub struct Mutation {
    pub old_root: Field,
    pub new_root: Field,
    pub leaf: Leaf,
    pub leaf_hash: Field,
}

/// Writes an account's first leaf into an EMPTY slot. No key proof: a wrong key only bricks the registrant's own
/// account. A recovery key can be set here or by the current recovery key, never by a spend key.
pub fn register(
    slot: Field,
    path: [Field; KS_DEPTH],
    acc_secret: Field,
    nk_hash: Field,
    spend_key: EmbeddedCurvePoint,
    has_recovery: bool,
    recovery_key: EmbeddedCurvePoint,
) -> Mutation {
    let account = account_id(slot, acc_secret);
    let recovery = if has_recovery {
        recovery_commit(account, recovery_key)
    } else {
        0
    };
    let leaf = Leaf {
        account_id: account,
        nk_hash,
        version: 1,
        spend_commit: key_commit(account, spend_key),
        recovery_commit: recovery,
        pending_commit: 0,
        pending_eta: 0,
    };
    let leaf_hash = leaf.hash();
    Mutation {
        old_root: sparse_root(0, slot, path),
        new_root: sparse_root(leaf_hash, slot, path),
        leaf,
        leaf_hash,
    }
}

/// One keystore mutation, authorised by one Schnorr signature (a cold key signs as a group of one):
///   SCHEDULE      by the live spend key: a scheduled key that is already live becomes the stored key, and
///                 `new_commit` takes over at now + ROTATION_DELAY. It replaces any schedule that is not yet live.
///   RECOVER       by the recovery key: the same transition as SCHEDULE, so a recovered key also waits
///                 ROTATION_DELAY and the stored key keeps spending until then.
///   CANCEL        by the live spend key: drops a schedule that is not yet live (a recovery or its own rotation)
///                 and keeps the stored key.
///   SET_RECOVERY  by the recovery key: `new_commit` becomes the recovery commitment (0 removes it).
pub fn rotate(
    chain_id: Field,
    slot: Field,
    now: u64,
    op: u8,
    path: [Field; KS_DEPTH],
    old: Leaf,
    signer: EmbeddedCurvePoint,
    sig_r: EmbeddedCurvePoint,
    sig_z: Field,
    new_commit: Field,
) -> Mutation {
    assert(op <= OP_SET_RECOVERY, "unknown keystore op");
    let by_recovery = (op == OP_RECOVER) | (op == OP_SET_RECOVERY);
    if by_recovery {
        assert(old.recovery_commit != 0, "account has no recovery key");
    }
    let live_spend = old.live_spend_commit(now);
    let authorised = if by_recovery {
        recovery_commit(old.account_id, signer) == old.recovery_commit
    } else {
        key_commit(old.account_id, signer) == live_spend
    };
    assert(authorised, "signer not authorised for this op");

    let mut new = old;
    new.version = old.version + 1;
    if (op == OP_SCHEDULE) | (op == OP_RECOVER) {
        assert(new_commit != 0, "scheduled key commitment must be non-zero");
        new.spend_commit = live_spend;
        new.pending_commit = new_commit;
        new.pending_eta = now + ROTATION_DELAY;
    } else if op == OP_CANCEL {
        assert(old.pending_commit != 0, "no scheduled key to cancel");
        assert(now < old.pending_eta, "scheduled key already live");
        new.pending_commit = 0;
        new.pending_eta = 0;
    } else {
        new.recovery_commit = new_commit;
    }

    let old_hash = old.hash();
    let leaf_hash = new.hash();
    grumpkin::assert_schnorr(
        signer,
        sig_r,
        sig_z,
        action_message(chain_id, op, slot, old_hash, leaf_hash),
    );
    Mutation {
        old_root: sparse_root(old_hash, slot, path),
        new_root: sparse_root(leaf_hash, slot, path),
        leaf: new,
        leaf_hash,
    }
}

mod tests;
