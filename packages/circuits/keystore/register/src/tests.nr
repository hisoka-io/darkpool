// Golden vector shared with wallets keystore.test.ts and evm Keystore.test.ts.
use crate::main;
use ::shared::{grumpkin, sponge};
use ::shared::keystore::{
    account_id, EMPTY_ROOT, key_commit, KS_DEPTH, Leaf, recovery_commit, register, sparse_root,
};

global SLOT: Field = 777;
global ACC_SECRET: Field = 0x0a11ce5ec2e7;
global NK_BASE: Field = 19;

global ROOT_AFTER: Field = 0x093cd97a3a24292ce3b4db1cc797279cc7b8d4648271b4778538c093b36a6a19;
global LEAF: Field = 0x202277be00eea697094911c0a88b727f8fc69c4795b737590449d24307578c2e;
global SPEND_COMMIT: Field = 0x1a6831f03ec9cc96834ec1f3e8871b5912487c97acaaa7254c4be3343f660b7e;
global RECOVERY_COMMIT: Field = 0x211ee7eeaf15d3d146fb9f766685c6bc0e1162cf91bba78380acfcff5a0bcc11;

fn zero_path() -> [Field; KS_DEPTH] {
    let mut z = [0; KS_DEPTH];
    let mut cur = 0;
    for i in 0..KS_DEPTH {
        z[i] = cur;
        cur = sponge::hash(0, [cur, cur, i as Field]);
    }
    z
}

fn nk_hash() -> Field {
    grumpkin::fixed_base(NK_BASE).x
}

#[test]
fn kat_register_into_the_empty_tree() {
    let (old_root, new_root, leaf, spend, recovery) = main(
        SLOT,
        zero_path(),
        ACC_SECRET,
        nk_hash(),
        grumpkin::fixed_base(2),
        true,
        grumpkin::fixed_base(5),
    );
    assert(old_root == EMPTY_ROOT);
    assert(new_root == ROOT_AFTER);
    assert(leaf == LEAF);
    assert(spend == SPEND_COMMIT);
    assert(recovery == RECOVERY_COMMIT);
}

// A taken slot cannot be registered again, even with the very same leaf: its honest path proves the root with
// leaf 0 there, which is not the tree's root, so the contract's old_root == current check rejects it.
#[test]
fn kat_second_registration_of_a_taken_slot_proves_a_stale_root() {
    let (old_root, new_root, _, _, _) = main(
        SLOT,
        zero_path(),
        ACC_SECRET,
        nk_hash(),
        grumpkin::fixed_base(2),
        true,
        grumpkin::fixed_base(5),
    );
    assert(new_root == ROOT_AFTER);
    assert(old_root != ROOT_AFTER);
}

// The empty neighbour of a taken slot proves exactly the current root.
#[test]
fn kat_neighbour_slot_registration_proves_the_current_root() {
    let mut path = zero_path();
    path[0] = LEAF;
    let (old_root, new_root, _, _, _) = main(
        SLOT - 1,
        path,
        0x5eed,
        nk_hash(),
        grumpkin::fixed_base(2),
        false,
        grumpkin::fixed_base(5),
    );
    assert(old_root == ROOT_AFTER);
    assert(new_root != ROOT_AFTER);
}

// Golden vector for the tree fold, pinned in wallets keystore.test.ts too.
#[test]
fn sparse_root_parity_vector() {
    assert(
        sparse_root(0x1234, 5, zero_path())
            == 0x25f3e27a6fc6c312af9488f20acc39b365f7d29500583c35929ff160dbe24372,
    );
}

#[test(should_fail)]
fn slot_beyond_the_tree_is_rejected() {
    let _ = sparse_root(0x1234, 0x100000, zero_path());
}

#[test]
fn register_writes_the_first_leaf_into_an_empty_slot() {
    let r = register(
        SLOT,
        zero_path(),
        ACC_SECRET,
        nk_hash(),
        grumpkin::fixed_base(2),
        true,
        grumpkin::fixed_base(5),
    );
    let account = account_id(SLOT, ACC_SECRET);
    let expected = Leaf {
        account_id: account,
        nk_hash: nk_hash(),
        version: 1,
        spend_commit: key_commit(account, grumpkin::fixed_base(2)),
        recovery_commit: recovery_commit(account, grumpkin::fixed_base(5)),
        pending_commit: 0,
        pending_eta: 0,
    };
    assert(r.old_root == EMPTY_ROOT);
    assert(r.leaf_hash == expected.hash());
    assert(r.new_root == sparse_root(expected.hash(), SLOT, zero_path()));
}

#[test]
fn register_without_recovery_key_leaves_it_zero() {
    let r = register(
        SLOT,
        zero_path(),
        ACC_SECRET,
        nk_hash(),
        grumpkin::fixed_base(2),
        false,
        grumpkin::fixed_base(5),
    );
    assert(r.leaf.recovery_commit == 0);
    assert(r.leaf.spend_commit == SPEND_COMMIT);
}

#[test]
fn register_binds_the_account_to_its_slot() {
    let r5 = register(
        5,
        zero_path(),
        ACC_SECRET,
        nk_hash(),
        grumpkin::fixed_base(2),
        false,
        grumpkin::fixed_base(5),
    );
    let r6 = register(
        6,
        zero_path(),
        ACC_SECRET,
        nk_hash(),
        grumpkin::fixed_base(2),
        false,
        grumpkin::fixed_base(5),
    );
    assert(r5.leaf.account_id != r6.leaf.account_id);
    assert(r5.leaf.account_id == account_id(5, ACC_SECRET));
}

// The key and recovery commitments of one key differ (separate tags), and both are salted with the account id.
#[test]
fn commitments_are_separated_and_salted() {
    let k = grumpkin::fixed_base(2);
    let a = account_id(SLOT, ACC_SECRET);
    assert(key_commit(a, k) != recovery_commit(a, k));
    assert(key_commit(a, k) != key_commit(a + 1, k));
}
