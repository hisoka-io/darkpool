// SPDX-License-Identifier: Apache-2.0
pragma circom 2.2.3;

include "lib/jubjub.circom";
include "lib/note.circom";
include "lib/mint.circom";

// assumes nothing; ensures the compliance key and nk_pub have prime order n, owner = AddressOwner of the key or account words with NK.x = nk_pub[0], parents = 0 and MintPartial (asset_id = 0, value = 0), and publishes [bound_params_hash, compliance_pubkey_x, compliance_pubkey_y, core, eph_x, ct[0..4]].
template Posting() {
    signal input bound_params_hash_in;
    signal input compliance_pubkey_x_in;
    signal input compliance_pubkey_y_in;
    signal input compliance_pk_eighth[2];
    signal input note[9];
    signal input is_account;
    signal input ak[2];
    signal input ak_eighth[2];
    signal input handle;
    signal input nk_pub[2];
    signal input nk_pub_eighth[2];
    signal input owner_tag;
    signal input eph_bits[252];
    signal output bound_params_hash;
    signal output compliance_pubkey_x;
    signal output compliance_pubkey_y;
    signal output core;
    signal output eph_x;
    signal output ct[5];

    bound_params_hash <== bound_params_hash_in;
    compliance_pubkey_x <== compliance_pubkey_x_in;
    compliance_pubkey_y <== compliance_pubkey_y_in;

    component compliance_key = SubgroupPoint();
    compliance_key.p <== [compliance_pubkey_x_in, compliance_pubkey_y_in];
    compliance_key.eighth <== compliance_pk_eighth;

    component nk_point = SubgroupPoint();
    nk_point.p <== nk_pub;
    nk_point.eighth <== nk_pub_eighth;
    _ <== nk_point.out[1];

    signal owner <== AddressOwner()(is_account, ak, ak_eighth, handle, nk_point.out[0], owner_tag);
    note[5] === owner;
    note[7] === 0;

    component posted = MintPartial();
    posted.note <== note;
    posted.eph_bits <== eph_bits;
    posted.k <== compliance_key.out;
    posted.nk_x <== nk_point.out[0];
    core <== posted.core;
    eph_x <== posted.eph_x;
    ct <== posted.ct;
}
