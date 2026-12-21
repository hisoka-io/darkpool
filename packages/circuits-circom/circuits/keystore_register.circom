// SPDX-License-Identifier: Apache-2.0
pragma circom 2.2.3;

include "lib/field.circom";
include "lib/tree.circom";
include "lib/keystore.circom";

// assumes nothing; ensures slot < 2^20, has_recovery is 0 or 1, account_id = H(KS_ACCOUNT, [slot, acc_secret]), spend_commit = H(KS_KEY, [account_id, spend_key]), recovery_commit = has_recovery * H(KS_RECOVERY, [account_id, recovery_key]), new_leaf = H(KS_LEAF, [account_id, 1, spend_commit, recovery_commit, 0, 0]), and old_root, new_root are the sparse roots of the empty leaf 0 and of new_leaf at slot along path, both steered by the one split of slot; the two keys are hashed as given, with no curve check.
template KeystoreRegister() {
    signal input slot_in;
    signal input path[20];
    signal input acc_secret;
    signal input spend_key[2];
    signal input has_recovery;
    signal input recovery_key[2];
    signal output slot;
    signal output old_root;
    signal output new_root;
    signal output new_leaf;
    signal output spend_commit;
    signal output recovery_commit;

    slot <== slot_in;
    signal slot_bit[20] <== Bits(20)(slot);
    Bool()(has_recovery);

    signal account_id <== KsAccountId()(slot, acc_secret);
    spend_commit <== KsKeyCommit()(account_id, spend_key);
    signal recovery_hash <== KsRecoveryCommit()(account_id, recovery_key);
    recovery_commit <== has_recovery * recovery_hash;
    new_leaf <== KsLeafHash()([account_id, 1, spend_commit, recovery_commit, 0, 0]);

    old_root <== SparseRoot(20)(0, slot_bit, path);
    new_root <== SparseRoot(20)(new_leaf, slot_bit, path);
}
