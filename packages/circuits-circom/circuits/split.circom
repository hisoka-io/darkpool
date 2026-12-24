// SPDX-License-Identifier: Apache-2.0
pragma circom 2.2.3;

include "lib/field.circom";
include "lib/sponge.circom";
include "lib/tags.circom";
include "lib/jubjub.circom";
include "lib/schnorr.circom";
include "lib/mint.circom";
include "lib/spend.circom";

// assumes nothing (the pool checks root, ks_root, time_word, hook_root and bound_params_hash, and marks nullifier spent); ensures the compliance key has prime order n, Authorize holds, note_in is a note of version noteVersion() without a rule, owned by the spender, under root at index_in with nullifier, both outputs are MintSelf notes of note_in's asset whose owner is SelfOwner(blind) and whose parents is index_in, their psi differ, their values sum to note_in's value, and ak signed H(MSG_SPLIT, [nullifier, out_1_leaf, out_2_leaf, bound_params_hash]).
template Split() {
    signal input bound_params_hash_in;
    signal input time_word_in;
    signal input ks_root_in;
    signal input hook_root_in;
    signal input compliance_pubkey_x_in;
    signal input compliance_pubkey_y_in;
    signal input compliance_pk_eighth[2];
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
    signal input note_out_1[9];
    signal input eph_1_bits[252];
    signal input blind_1;
    signal input note_out_2[9];
    signal input eph_2_bits[252];
    signal input blind_2;
    signal output bound_params_hash;
    signal output time_word;
    signal output ks_root;
    signal output hook_root;
    signal output compliance_pubkey_x;
    signal output compliance_pubkey_y;
    signal output nullifier;
    signal output root;
    signal output out_1_leaf;
    signal output out_1_eph_x;
    signal output out_1_ct[5];
    signal output out_2_leaf;
    signal output out_2_eph_x;
    signal output out_2_ct[5];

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

    component opened = OpenInput();
    opened.note <== note_in;
    opened.owner <== spender.owner;
    opened.shared_x <== InputKey()(spender.nk_u, c_mint, c_mint_eighth);
    opened.c_mint_x <== c_mint[0];
    opened.index <== index_in;
    opened.path <== path_in;
    opened.rule <== 0;
    nullifier <== opened.nullifier;
    root <== opened.root;

    note_out_1[1] === note_in[1];
    note_out_2[1] === note_in[1];
    NonZero()(note_out_1[6] - note_out_2[6]);
    signal owner_1 <== SelfOwner()(keystore_is_account, spender.owner, spender.account_id, blind_1, spender.nk_x, owner_tag);
    signal owner_2 <== SelfOwner()(keystore_is_account, spender.owner, spender.account_id, blind_2, spender.nk_x, owner_tag);
    note_out_1[5] === owner_1;
    note_out_2[5] === owner_2;
    note_out_1[7] === index_in;
    note_out_2[7] === index_in;
    Conservation(1, 2)([note_in[4]], [note_out_1[4], note_out_2[4]], 0);

    component out_1 = MintSelf();
    out_1.note <== note_out_1;
    out_1.eph_bits <== eph_1_bits;
    out_1.k <== compliance_pk.out;
    out_1.nk_x <== spender.nk_x;
    out_1_leaf <== out_1.leaf;
    out_1_eph_x <== out_1.eph_x;
    out_1_ct <== out_1.ct;

    component out_2 = MintSelf();
    out_2.note <== note_out_2;
    out_2.eph_bits <== eph_2_bits;
    out_2.k <== compliance_pk.out;
    out_2.nk_x <== spender.nk_x;
    out_2_leaf <== out_2.leaf;
    out_2_eph_x <== out_2.eph_x;
    out_2_ct <== out_2.ct;

    signal message <== Hash(tagMsgSplit(), 4)([nullifier, out_1_leaf, out_2_leaf, bound_params_hash_in]);
    SchnorrVerify()(spender.ak_sub, sig_r, sig_z_bits, message);
}
