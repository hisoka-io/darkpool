// SPDX-License-Identifier: Apache-2.0
pragma circom 2.2.3;

include "lib/field.circom";
include "lib/sponge.circom";
include "lib/tags.circom";
include "lib/jubjub.circom";
include "lib/schnorr.circom";
include "lib/mint.circom";
include "lib/spend.circom";

// assumes nothing (the pool checks root, ks_root, time_word, hook_root and bound_params_hash, and marks both nullifiers spent); ensures the compliance key has prime order n, Authorize holds, note_a and note_b are notes of version noteVersion() without a rule that committed to c_mint, both sit under root, at index_a < index_b (OpenInput bounds both below 2^32, so index_b - index_a - 1 is below 2^64 exactly then), with nullifier_a and nullifier_b from one InputKey, note_a is owned by the spender and note_b by SelfOwner(blind_b), note_out is a MintSelf note of the asset of both inputs whose owner is SelfOwner(blind_out), whose parents is index_a + index_b * 2^32 and whose value is the sum of both input values, and ak signed H(MSG_JOIN, [nullifier_a, nullifier_b, out_leaf, bound_params_hash]).
template Join() {
    signal input bound_params_hash_in;
    signal input time_word_in;
    signal input ks_root_in;
    signal input hook_root_in;
    signal input compliance_pubkey_x_in;
    signal input compliance_pubkey_y_in;
    signal input compliance_pk_eighth[2];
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
    signal input note_a[9];
    signal input index_a;
    signal input path_a[32];
    signal input note_b[9];
    signal input blind_b;
    signal input index_b;
    signal input path_b[32];
    signal input sig_r[2];
    signal input sig_z_bits[252];
    signal input note_out[9];
    signal input eph_out_bits[252];
    signal input blind_out;
    signal output bound_params_hash;
    signal output time_word;
    signal output ks_root;
    signal output hook_root;
    signal output compliance_pubkey_x;
    signal output compliance_pubkey_y;
    signal output nullifier_a;
    signal output nullifier_b;
    signal output root;
    signal output out_leaf;
    signal output out_eph_x;
    signal output out_ct[5];

    bound_params_hash <== bound_params_hash_in;
    time_word <== time_word_in;
    ks_root <== ks_root_in;
    hook_root <== hook_root_in;
    compliance_pubkey_x <== compliance_pubkey_x_in;
    compliance_pubkey_y <== compliance_pubkey_y_in;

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
    _ <== spender.now;
    _ <== spender.root_time;

    signal shared_x <== InputKey()(spender.nk_u, c_mint, c_mint_eighth);

    component open_a = OpenInput();
    open_a.note <== note_a;
    open_a.owner <== spender.owner;
    open_a.shared_x <== shared_x;
    open_a.c_mint_x <== c_mint[0];
    open_a.index <== index_a;
    open_a.path <== path_a;
    open_a.rule <== 0;

    signal owner_b <== SelfOwner()(keystore_is_account, spender.owner, spender.account_id, blind_b, spender.nk_x, owner_tag);
    component open_b = OpenInput();
    open_b.note <== note_b;
    open_b.owner <== owner_b;
    open_b.shared_x <== shared_x;
    open_b.c_mint_x <== c_mint[0];
    open_b.index <== index_b;
    open_b.path <== path_b;
    open_b.rule <== 0;

    open_b.root === open_a.root;
    Range(64)(index_b - index_a - 1);

    note_b[1] === note_a[1];
    note_out[1] === note_a[1];
    signal owner_out <== SelfOwner()(keystore_is_account, spender.owner, spender.account_id, blind_out, spender.nk_x, owner_tag);
    note_out[5] === owner_out;
    note_out[7] === index_a + index_b * 2 ** 32;
    Conservation(2, 1)([note_a[4], note_b[4]], [note_out[4]], 0);

    component minted = MintSelf();
    minted.note <== note_out;
    minted.eph_bits <== eph_out_bits;
    minted.k <== compliance_pk.out;
    minted.nk_x <== spender.nk_x;

    signal message <== Hash(tagMsgJoin(), 4)([open_a.nullifier, open_b.nullifier, minted.leaf, bound_params_hash_in]);
    component signature = SchnorrVerify();
    signature.ak <== spender.ak_sub;
    signature.sig_r <== sig_r;
    signature.sig_z_bits <== sig_z_bits;
    signature.m <== message;

    nullifier_a <== open_a.nullifier;
    nullifier_b <== open_b.nullifier;
    root <== open_a.root;
    out_leaf <== minted.leaf;
    out_eph_x <== minted.eph_x;
    out_ct <== minted.ct;
}
