// SPDX-License-Identifier: Apache-2.0
pragma circom 2.2.3;

include "lib/field.circom";
include "lib/sponge.circom";
include "lib/tags.circom";
include "lib/jubjub.circom";
include "lib/schnorr.circom";
include "lib/mint.circom";
include "lib/spend.circom";
include "lib/rule.circom";

// assumes nothing (the pool checks root, ks_root, time_word, hook_root, recipient and bound_params_hash, and marks nullifier spent); ensures the compliance key has prime order n, Authorize holds, rule_words are a TIMELOCK rule that TimelockOpen finds open at the now and root time of time_word, old_note is a note of version noteVersion() whose conditions_hash is H(RULE, [1, rule_words]), owned by the spender, under root at old_note_index with nullifier, withdraw_value < 2^128, change_note is a MintSelf note (so without a rule) of old_note's asset whose owner is SelfOwner(change_blind) and whose parents is old_note_index, old_note's value = change_note's value + withdraw_value, and ak signed H(MSG_WITHDRAW, [nullifier, change_leaf, withdraw_value, asset_id, bound_params_hash]).
template RuleWithdraw() {
    signal input bound_params_hash_in;
    signal input time_word_in;
    signal input ks_root_in;
    signal input hook_root_in;
    signal input compliance_pubkey_x_in;
    signal input compliance_pubkey_y_in;
    signal input compliance_pk_eighth[2];
    signal input recipient_in;
    signal input withdraw_value_in;
    signal input old_note[9];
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
    signal input c_mint[2];
    signal input c_mint_eighth[2];
    signal input old_note_index;
    signal input old_note_path[32];
    signal input sig_r[2];
    signal input sig_z_bits[252];
    signal input change_note[9];
    signal input change_eph_bits[252];
    signal input change_blind;
    signal input rule_words[8];
    signal output bound_params_hash;
    signal output time_word;
    signal output ks_root;
    signal output hook_root;
    signal output compliance_pubkey_x;
    signal output compliance_pubkey_y;
    signal output recipient;
    signal output withdraw_value;
    signal output nullifier;
    signal output root;
    signal output asset_id;
    signal output change_leaf;
    signal output change_eph_x;
    signal output change_ct[5];

    bound_params_hash <== bound_params_hash_in;
    time_word <== time_word_in;
    ks_root <== ks_root_in;
    hook_root <== hook_root_in;
    compliance_pubkey_x <== compliance_pubkey_x_in;
    compliance_pubkey_y <== compliance_pubkey_y_in;
    recipient <== recipient_in;
    withdraw_value <== withdraw_value_in;

    component compliance_pk = SubgroupPoint();
    compliance_pk.p <== [compliance_pubkey_x_in, compliance_pubkey_y_in];
    compliance_pk.eighth <== compliance_pk_eighth;

    component spender = Authorize();
    spender.ak <== ak;
    spender.ak_eighth <== ak_eighth;
    spender.nk_bits <== nk_bits;
    spender.owner_tag <== owner_tag;
    spender.keystore_is_account <== keystore_is_account;
    spender.keystore_slot <== keystore_slot;
    spender.keystore_acc_secret <== keystore_acc_secret;
    spender.keystore_blind <== keystore_blind;
    spender.keystore_leaf <== keystore_leaf;
    spender.keystore_path <== keystore_path;
    spender.ks_root <== ks_root_in;
    spender.time_word <== time_word_in;

    component lock = TimelockOpen();
    lock.rule_words <== rule_words;
    lock.now <== spender.now;
    lock.root_time <== spender.root_time;
    component conditions = RuleHash(kindTimelock());
    conditions.rule_words <== rule_words;

    component key = InputKey();
    key.nk_u <== spender.nk_u;
    key.c_mint <== c_mint;
    key.c_mint_eighth <== c_mint_eighth;

    component opened = OpenInput();
    opened.note <== old_note;
    opened.owner <== spender.owner;
    opened.shared_x <== key.shared_x;
    opened.c_mint_x <== c_mint[0];
    opened.index <== old_note_index;
    opened.path <== old_note_path;
    opened.rule <== conditions.out;
    nullifier <== opened.nullifier;
    root <== opened.root;
    asset_id <== old_note[1];

    component change_owner = SelfOwner();
    change_owner.is_account <== keystore_is_account;
    change_owner.owner <== spender.owner;
    change_owner.account_id <== spender.account_id;
    change_owner.blind <== change_blind;
    change_owner.nk_x <== spender.nk_x;
    change_owner.owner_tag <== owner_tag;

    change_note[1] === old_note[1];
    change_note[5] === change_owner.out;
    change_note[7] === old_note_index;

    component amount = Range(128);
    amount.in <== withdraw_value_in;
    component conserved = Conservation(1, 1);
    conserved.ins <== [old_note[4]];
    conserved.outs <== [change_note[4]];
    conserved.public_out <== withdraw_value_in;

    component change = MintSelf();
    change.note <== change_note;
    change.eph_bits <== change_eph_bits;
    change.k <== compliance_pk.out;
    change.nk_x <== spender.nk_x;
    change_leaf <== change.leaf;
    change_eph_x <== change.eph_x;
    change_ct <== change.ct;

    component message = Hash(tagMsgWithdraw(), 5);
    message.in <== [opened.nullifier, change.leaf, withdraw_value_in, old_note[1], bound_params_hash_in];

    component signed = SchnorrVerify();
    signed.ak <== spender.ak_sub;
    signed.sig_r <== sig_r;
    signed.sig_z_bits <== sig_z_bits;
    signed.m <== message.out;
}
