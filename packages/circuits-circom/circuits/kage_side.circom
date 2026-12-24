// SPDX-License-Identifier: Apache-2.0
pragma circom 2.2.3;

include "lib/field.circom";
include "lib/sponge.circom";
include "lib/tags.circom";
include "lib/jubjub.circom";
include "lib/schnorr.circom";
include "lib/mint.circom";
include "lib/spend.circom";

// assumes nothing (the pool checks root, ks_root, time_word, hook_root and bound_params_hash, marks nullifier spent, and accepts this proof only beside a second one whose give_leg equals this want_leg and whose want_leg equals this give_leg, under the same compliance key, with partner zero or the other nullifier); ensures the compliance key has prime order n, Authorize holds, note_in is a note of version noteVersion() without a rule, owned by the spender, under root at index_in with nullifier, change_note and fee_note carry note_in's asset, note_in's value = change value + fee value + give_value with all four below 2^128, give_value != 0, the received value != 0, the received asset differs from note_in's, change and received are MintSelf notes whose owner is SelfOwner(blind) and whose parents is index_in, fee is a MintPayment(0) note to the payee words, the three psi differ pairwise, give_leg = H(SWAP_LEG, [note_in asset, give_value, salt]), want_leg = H(SWAP_LEG, [received asset, received value, salt]), partner = partner_in, and ak signed H(MSG_SWAP_SIDE, [nullifier, change_leaf, received_leaf, fee_leaf, fee_tag, give_leg, want_leg, partner, bound_params_hash]).
template KageSide() {
    signal input bound_params_hash_in;
    signal input time_word_in;
    signal input ks_root_in;
    signal input hook_root_in;
    signal input compliance_pubkey_x_in;
    signal input compliance_pubkey_y_in;
    signal input compliance_pk_eighth[2];
    signal input partner_in;
    signal input note_in[9];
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
    signal input index_in;
    signal input path_in[32];
    signal input sig_r[2];
    signal input sig_z_bits[252];
    signal input give_value;
    signal input salt;
    signal input change_note[9];
    signal input change_eph_bits[252];
    signal input change_blind;
    signal input received_note[9];
    signal input received_eph_bits[252];
    signal input received_blind;
    signal input fee_note[9];
    signal input fee_eph_bits[252];
    signal input payee_is_account;
    signal input payee_ak[2];
    signal input payee_ak_eighth[2];
    signal input payee_handle;
    signal input payee_nk_x;
    signal input payee_owner_tag;
    signal input payee_view[2];
    signal input payee_view_eighth[2];
    signal output bound_params_hash;
    signal output time_word;
    signal output ks_root;
    signal output hook_root;
    signal output compliance_pubkey_x;
    signal output compliance_pubkey_y;
    signal output nullifier;
    signal output root;
    signal output give_leg;
    signal output want_leg;
    signal output partner;
    signal output fee_tag;
    signal output fee_cek_wrap;
    signal output change_leaf;
    signal output change_eph_x;
    signal output change_ct[5];
    signal output received_leaf;
    signal output received_eph_x;
    signal output received_ct[5];
    signal output fee_leaf;
    signal output fee_eph_x;
    signal output fee_ct[5];

    bound_params_hash <== bound_params_hash_in;
    time_word <== time_word_in;
    ks_root <== ks_root_in;
    hook_root <== hook_root_in;
    compliance_pubkey_x <== compliance_pubkey_x_in;
    compliance_pubkey_y <== compliance_pubkey_y_in;
    partner <== partner_in;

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

    component input_key = InputKey();
    input_key.nk_u <== spender.nk_u;
    input_key.c_mint <== c_mint;
    input_key.c_mint_eighth <== c_mint_eighth;

    component opened = OpenInput();
    opened.note <== note_in;
    opened.owner <== spender.owner;
    opened.shared_x <== input_key.shared_x;
    opened.c_mint_x <== c_mint[0];
    opened.index <== index_in;
    opened.path <== path_in;
    opened.rule <== 0;
    nullifier <== opened.nullifier;
    root <== opened.root;

    change_note[1] === note_in[1];
    fee_note[1] === note_in[1];

    component give_range = Range(128);
    give_range.in <== give_value;
    component conserved = Conservation(1, 2);
    conserved.ins <== [note_in[4]];
    conserved.outs <== [change_note[4], fee_note[4]];
    conserved.public_out <== give_value;

    component assets_differ = NonZero();
    assets_differ.in <== received_note[1] - note_in[1];
    component give_nonzero = NonZero();
    give_nonzero.in <== give_value;
    component received_nonzero = NonZero();
    received_nonzero.in <== received_note[4];

    component change_owner = SelfOwner();
    change_owner.is_account <== keystore_is_account;
    change_owner.owner <== spender.owner;
    change_owner.account_id <== spender.account_id;
    change_owner.blind <== change_blind;
    change_owner.nk_x <== spender.nk_x;
    change_owner.owner_tag <== owner_tag;
    change_note[5] === change_owner.out;
    change_note[7] === index_in;

    component received_owner = SelfOwner();
    received_owner.is_account <== keystore_is_account;
    received_owner.owner <== spender.owner;
    received_owner.account_id <== spender.account_id;
    received_owner.blind <== received_blind;
    received_owner.nk_x <== spender.nk_x;
    received_owner.owner_tag <== owner_tag;
    received_note[5] === received_owner.out;
    received_note[7] === index_in;

    component change = MintSelf();
    change.note <== change_note;
    change.eph_bits <== change_eph_bits;
    change.k <== compliance_pk.out;
    change.nk_x <== spender.nk_x;
    change_leaf <== change.leaf;
    change_eph_x <== change.eph_x;
    change_ct <== change.ct;

    component received = MintSelf();
    received.note <== received_note;
    received.eph_bits <== received_eph_bits;
    received.k <== compliance_pk.out;
    received.nk_x <== spender.nk_x;
    received_leaf <== received.leaf;
    received_eph_x <== received.eph_x;
    received_ct <== received.ct;

    component fee = MintPayment(0);
    fee.note <== fee_note;
    fee.eph_bits <== fee_eph_bits;
    fee.k <== compliance_pk.out;
    fee.payee_is_account <== payee_is_account;
    fee.payee_ak <== payee_ak;
    fee.payee_ak_eighth <== payee_ak_eighth;
    fee.payee_handle <== payee_handle;
    fee.payee_nk_x <== payee_nk_x;
    fee.payee_owner_tag <== payee_owner_tag;
    fee.payee_view <== payee_view;
    fee.payee_view_eighth <== payee_view_eighth;
    fee_leaf <== fee.leaf;
    fee_eph_x <== fee.eph_x;
    fee_tag <== fee.tag;
    fee_cek_wrap <== fee.cek_wrap;
    fee_ct <== fee.ct;

    component psi_change_received = NonZero();
    psi_change_received.in <== change_note[6] - received_note[6];
    component psi_change_fee = NonZero();
    psi_change_fee.in <== change_note[6] - fee_note[6];
    component psi_received_fee = NonZero();
    psi_received_fee.in <== received_note[6] - fee_note[6];

    component give = Hash(tagSwapLeg(), 3);
    give.in <== [note_in[1], give_value, salt];
    give_leg <== give.out;
    component want = Hash(tagSwapLeg(), 3);
    want.in <== [received_note[1], received_note[4], salt];
    want_leg <== want.out;

    component message = Hash(tagMsgSwapSide(), 9);
    message.in <== [nullifier, change_leaf, received_leaf, fee_leaf, fee_tag, give_leg, want_leg, partner_in, bound_params_hash_in];
    component signature = SchnorrVerify();
    signature.ak <== spender.ak_sub;
    signature.sig_r <== sig_r;
    signature.sig_z_bits <== sig_z_bits;
    signature.m <== message.out;
}
