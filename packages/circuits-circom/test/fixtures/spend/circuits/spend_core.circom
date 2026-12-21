// SPDX-License-Identifier: Apache-2.0
pragma circom 2.2.3;

include "lib/spend.circom";

// assumes nothing; ensures the spend core as an entry circuit wires it: Authorize, InputKey on its nk_u, OpenInput on its owner and on c_mint[0], SelfOwner for one blind. A test circuit, never a statement.
template SpendCore() {
    signal input ak[2];
    signal input ak_eighth[2];
    signal input nk_bits[252];
    signal input owner_tag;
    signal input keystore_is_account;
    signal input keystore_slot;
    signal input keystore_acc_secret;
    signal input keystore_blind;
    signal input keystore_leaf[6];
    signal input keystore_path[20];
    signal input ks_root;
    signal input time_word;
    signal input c_mint[2];
    signal input c_mint_eighth[2];
    signal input note[9];
    signal input index;
    signal input path[32];
    signal input rule;
    signal input blind;
    signal output owner;
    signal output nk_x;
    signal output account_id;
    signal output now;
    signal output root_time;
    signal output shared_x;
    signal output nullifier;
    signal output root;
    signal output self_owner;

    component auth = Authorize();
    auth.ak <== ak;
    auth.ak_eighth <== ak_eighth;
    auth.nk_bits <== nk_bits;
    auth.owner_tag <== owner_tag;
    auth.keystore_is_account <== keystore_is_account;
    auth.keystore_slot <== keystore_slot;
    auth.keystore_acc_secret <== keystore_acc_secret;
    auth.keystore_blind <== keystore_blind;
    auth.keystore_leaf <== keystore_leaf;
    auth.keystore_path <== keystore_path;
    auth.ks_root <== ks_root;
    auth.time_word <== time_word;
    owner <== auth.owner;
    nk_x <== auth.nk_x;
    account_id <== auth.account_id;
    now <== auth.now;
    root_time <== auth.root_time;
    _ <== auth.ak_sub;

    shared_x <== InputKey()(auth.nk_u, c_mint, c_mint_eighth);
    (nullifier, root) <== OpenInput()(note, owner, shared_x, c_mint[0], index, path, rule);
    self_owner <== SelfOwner()(keystore_is_account, owner, account_id, blind, nk_x, owner_tag);
}
