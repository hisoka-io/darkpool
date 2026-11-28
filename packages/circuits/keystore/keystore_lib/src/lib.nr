//! Keystore accounts: a note's owner commits to an account, and the account's spend authority lives in that
//! account's leaf of a fixed-depth sparse keystore tree. A mutation rewrites the leaf in place, so a key rotates
//! without moving a note. The account-plus-keystore shape follows Privacy Pools v2 (0xbow-io/privacy-pools-v2-monorepo
//! at 61fac03, packages/contracts/src/contracts/Keystore.sol); the timelock, the recovery key and proof-driven
//! (private) mutation are additions.
//!
//! Invariants the circuits rely on:
//! - account_id commits to its slot (written once, by `register`) and every mutation copies account_id and nk_hash
//!   from the old leaf, so an account has one leaf position and a fixed nullifier-key hash forever.
//! - version grows by one per mutation, so a slot never holds the same leaf twice and a root never repeats.
//! - every mutation publishes the leaf's mutable fields, so whoever holds the account statics (account_id, nk_hash)
//!   can open the current leaf without knowing a key someone else scheduled.

use ecdh::Point;
use poseidon::poseidon2::Poseidon2;
use shared::frost::verify_frost_spend;

pub global KS_DEPTH: u32 = 20;

// A scheduled spend key becomes the only spend key this long after it is scheduled (48 h).
pub global ROTATION_DELAY: u64 = 172800;

pub global OP_SCHEDULE: u8 = 0;
pub global OP_RECOVER: u8 = 1;
pub global OP_CANCEL: u8 = 2;
pub global OP_SET_RECOVERY: u8 = 3;

// keccak256("hisoka.keystore.leaf.v1") % BN254_Fr
pub global LEAF_DOMAIN: Field = 0x1dd4a26f320b4823ba18f53f65b2f7403515646acbcbcfd7dab02ae9c5e02ea6;
// keccak256("hisoka.keystore.account.v1") % BN254_Fr
pub global ACCOUNT_DOMAIN: Field =
    0x22ccdfb7169d70e89a0a03af0e0e717aebd16131ab8208e51e7f4cab0d36b4c2;
// keccak256("hisoka.keystore.key.v1") % BN254_Fr
pub global KEY_DOMAIN: Field = 0x114b6f8f65f7f9802fa3c8ba626b5ba25f72e5e2d8abc32116d7547d50fa96f4;
// keccak256("hisoka.keystore.recovery.v1") % BN254_Fr
pub global RECOVERY_DOMAIN: Field =
    0x0442cf5bf3c12039c37817106e0a8360595e4f1c18b8b2e5e1c830d3c1df2766;
// keccak256("hisoka.frost.action.keystore.v1") % BN254_Fr
pub global ACTION_KEYSTORE: Field =
    0x01fc4342136c031cd386ffaca5f6a708aeec04ef46696b72876a65b02033b6df;
// keccak256("hisoka.owner.account.v1") % BN254_Fr
pub global OWNER_ACCOUNT_DOMAIN: Field =
    0x256997a33bd7735f85417dbc515afffc2b2ca3727ced65f47539d28e0f3c4ae8;

// Root of the empty tree: z_0 = 0, z_{i+1} = Poseidon2([z_i, z_i, i], 3), EMPTY_ROOT = z_20.
pub global EMPTY_ROOT: Field = 0x16c0adee9d5bf5bf207a2a661b1e17b61c21079db759db2db4981ceeffc711e4;

pub struct Leaf {
    pub account_id: Field,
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
        Poseidon2::hash(
            [
                LEAF_DOMAIN,
                self.account_id,
                self.nk_hash,
                self.version,
                self.spend_commit,
                self.recovery_commit,
                self.pending_commit,
                self.pending_eta as Field,
            ],
            8,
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
    Poseidon2::hash([ACCOUNT_DOMAIN, slot, acc_secret], 3)
}

/// The account kind of the typed owner slot: the owner a payer is given for an account, one blind per address.
pub fn account_owner(account_id: Field, blind: Field) -> Field {
    Poseidon2::hash([OWNER_ACCOUNT_DOMAIN, account_id, blind], 3)
}

/// Key commitments are salted with account_id: one guardian group or reused key never links two accounts' events.
pub fn commit(domain: Field, account_id: Field, key: Point) -> Field {
    Poseidon2::hash([domain, account_id, key.x, key.y], 4)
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
        current = Poseidon2::hash([left, right, i as Field], 3);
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
    Poseidon2::hash(
        [ACTION_KEYSTORE, chain_id, op as Field, slot, old_leaf, new_leaf],
        6,
    )
}

pub fn assert_account_owns(note_owner: Field, account_id: Field, blind: Field) {
    assert(note_owner == account_owner(account_id, blind), "note not owned by this account");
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
    spend_key: Point,
    has_recovery: bool,
    recovery_key: Point,
) -> Mutation {
    let account = account_id(slot, acc_secret);
    let recovery_commit = if has_recovery {
        commit(RECOVERY_DOMAIN, account, recovery_key)
    } else {
        0
    };
    let leaf = Leaf {
        account_id: account,
        nk_hash,
        version: 1,
        spend_commit: commit(KEY_DOMAIN, account, spend_key),
        recovery_commit,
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

/// One keystore mutation, authorised by one Schnorr signature (verify_frost_spend; a cold key signs 1-of-1):
///   SCHEDULE      by the live spend key: a scheduled key that is already live becomes the stored key, and
///                 `new_commit` becomes the only spend key at now + ROTATION_DELAY. It replaces any schedule
///                 that is not yet live, so a thief and an owner holding one key contest; a recovery key ends it.
///   RECOVER       by the recovery key: `new_commit` becomes the stored spend key now and any schedule is dropped.
///   CANCEL        by the recovery key: drops a schedule that is not yet live; once live, RECOVER is the answer.
///   SET_RECOVERY  by the recovery key: `new_commit` becomes the recovery commitment (0 removes it).
pub fn rotate(
    chain_id: Field,
    slot: Field,
    now: u64,
    op: u8,
    path: [Field; KS_DEPTH],
    old: Leaf,
    signer: Point,
    sig_r: Point,
    sig_z: Field,
    new_commit: Field,
) -> Mutation {
    assert(op <= OP_SET_RECOVERY, "unknown keystore op");
    let by_recovery = op != OP_SCHEDULE;
    if by_recovery {
        assert(old.recovery_commit != 0, "account has no recovery key");
    }
    let live_spend = old.live_spend_commit(now);
    let (domain, authorised) = if by_recovery {
        (RECOVERY_DOMAIN, old.recovery_commit)
    } else {
        (KEY_DOMAIN, live_spend)
    };
    assert(
        commit(domain, old.account_id, signer) == authorised,
        "signer not authorised for this op",
    );

    let mut new = old;
    new.version = old.version + 1;
    if op == OP_SCHEDULE {
        assert(new_commit != 0, "scheduled key commitment must be non-zero");
        new.spend_commit = live_spend;
        new.pending_commit = new_commit;
        new.pending_eta = now + ROTATION_DELAY;
    } else if op == OP_RECOVER {
        assert(new_commit != 0, "recovered key commitment must be non-zero");
        new.spend_commit = new_commit;
        new.pending_commit = 0;
        new.pending_eta = 0;
    } else if op == OP_CANCEL {
        assert(old.pending_commit != 0, "no scheduled key to cancel");
        assert(now < old.pending_eta, "scheduled key already live; recover instead");
        new.pending_commit = 0;
        new.pending_eta = 0;
    } else {
        new.recovery_commit = new_commit;
    }

    let old_hash = old.hash();
    let leaf_hash = new.hash();
    verify_frost_spend(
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

/// Spend-side authorisation for a note owned by an account: the account owns the note, the leaf at the account's
/// slot belongs to it, and `spend_key` is the key live at `now`. Returns the keystore root the contract must accept
/// as recent. The caller proves control of `spend_key` and binds its nullifier key to `leaf.nk_hash`.
pub fn authorize_spend(
    note_owner: Field,
    owner_blind: Field,
    spend_key: Point,
    now: u64,
    slot: Field,
    acc_secret: Field,
    leaf: Leaf,
    path: [Field; KS_DEPTH],
) -> Field {
    let account = account_id(slot, acc_secret);
    assert(leaf.account_id == account, "keystore leaf belongs to another account");
    assert_account_owns(note_owner, account, owner_blind);
    assert(
        commit(KEY_DOMAIN, account, spend_key) == leaf.live_spend_commit(now),
        "key not authorised by the keystore",
    );
    sparse_root(leaf.hash(), slot, path)
}

mod tests;
