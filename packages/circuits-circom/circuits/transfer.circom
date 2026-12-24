// SPDX-License-Identifier: Apache-2.0
pragma circom 2.2.3;

include "lib/field.circom";
include "lib/sponge.circom";
include "lib/tags.circom";
include "lib/jubjub.circom";
include "lib/schnorr.circom";
include "lib/mint.circom";
include "lib/spend.circom";

// assumes nothing (the pool checks root, ks_root, time_word, hook_root and bound_params_hash, and marks nullifier spent); ensures the compliance key has prime order n, Authorize holds, old_note is a note of version noteVersion() without a rule, owned by the spender, under root at old_note_index with nullifier, payment_note is a MintPayment(2) note of old_note's asset with value != 0 for the payee words and memo, change_note is a MintSelf note of old_note's asset whose owner is SelfOwner(change_blind) and whose parents is old_note_index, the two psi differ, old_note's value = payment_note's value + change_note's value, and ak signed H(MSG_TRANSFER, [nullifier, payment_leaf, payment_tag, memo[0], memo[1], change_leaf, bound_params_hash]).
template Transfer() {
    signal input bound_params_hash_in;
    signal input time_word_in;
    signal input ks_root_in;
    signal input hook_root_in;
    signal input compliance_pubkey_x_in;
    signal input compliance_pubkey_y_in;
    signal input compliance_pk_eighth[2];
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
    signal input payee_is_account;
    signal input payee_ak[2];
    signal input payee_ak_eighth[2];
    signal input payee_handle;
    signal input payee_nk_x;
    signal input payee_owner_tag;
    signal input payee_view[2];
    signal input payee_view_eighth[2];
    signal input payment_note[9];
    signal input payment_eph_bits[252];
    signal input memo[2];
    signal input change_note[9];
    signal input change_eph_bits[252];
    signal input change_blind;
    signal output bound_params_hash;
    signal output time_word;
    signal output ks_root;
    signal output hook_root;
    signal output compliance_pubkey_x;
    signal output compliance_pubkey_y;
    signal output nullifier;
    signal output root;
    signal output payment_leaf;
    signal output payment_eph_x;
    signal output payment_tag;
    signal output cek_wrap;
    signal output payment_ct[7];
    signal output change_leaf;
    signal output change_eph_x;
    signal output change_ct[5];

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
    opened.rule <== 0;
    nullifier <== opened.nullifier;
    root <== opened.root;

    component change_owner = SelfOwner();
    change_owner.is_account <== keystore_is_account;
    change_owner.owner <== spender.owner;
    change_owner.account_id <== spender.account_id;
    change_owner.blind <== change_blind;
    change_owner.nk_x <== spender.nk_x;
    change_owner.owner_tag <== owner_tag;

    payment_note[1] === old_note[1];
    change_note[1] === old_note[1];
    component paid = NonZero();
    paid.in <== payment_note[4];
    component distinct = NonZero();
    distinct.in <== payment_note[6] - change_note[6];
    change_note[5] === change_owner.out;
    change_note[7] === old_note_index;

    component conserved = Conservation(1, 2);
    conserved.ins <== [old_note[4]];
    conserved.outs <== [payment_note[4], change_note[4]];
    conserved.public_out <== 0;

    component payment = MintPayment(2);
    payment.note <== payment_note;
    payment.eph_bits <== payment_eph_bits;
    payment.k <== compliance_pk.out;
    payment.payee_is_account <== payee_is_account;
    payment.payee_ak <== payee_ak;
    payment.payee_ak_eighth <== payee_ak_eighth;
    payment.payee_handle <== payee_handle;
    payment.payee_nk_x <== payee_nk_x;
    payment.payee_owner_tag <== payee_owner_tag;
    payment.payee_view <== payee_view;
    payment.payee_view_eighth <== payee_view_eighth;
    payment.memo <== memo;
    payment_leaf <== payment.leaf;
    payment_eph_x <== payment.eph_x;
    payment_tag <== payment.tag;
    cek_wrap <== payment.cek_wrap;
    payment_ct <== payment.ct;

    component change = MintSelf();
    change.note <== change_note;
    change.eph_bits <== change_eph_bits;
    change.k <== compliance_pk.out;
    change.nk_x <== spender.nk_x;
    change_leaf <== change.leaf;
    change_eph_x <== change.eph_x;
    change_ct <== change.ct;

    component message = Hash(tagMsgTransfer(), 7);
    message.in <== [opened.nullifier, payment.leaf, payment.tag, memo[0], memo[1], change.leaf, bound_params_hash_in];

    component signed = SchnorrVerify();
    signed.ak <== spender.ak_sub;
    signed.sig_r <== sig_r;
    signed.sig_z_bits <== sig_z_bits;
    signed.m <== message.out;
}
