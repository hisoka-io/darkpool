// SPDX-License-Identifier: Apache-2.0
pragma circom 2.2.3;

include "lib/jubjub.circom";
include "lib/note.circom";
include "lib/mint.circom";
include "lib/rule.circom";

// assumes nothing (the pool checks bound_params_hash and the compliance key words); ensures the compliance key and nk_pub have prime order n, the note's owner is AddressOwner of the key or account words with NK.x = nk_pub[0], its parents is 0, rule_words are TimelockWords, its conditions_hash is H(RULE, [1, rule_words]) and it is a MintSelfUnderRule note; publishes [bound_params_hash, compliance_pubkey_x, compliance_pubkey_y, leaf, eph_x, value, asset_id, ct[0..4]].
template RuleDeposit() {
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
    signal input rule_words[8];
    signal output bound_params_hash;
    signal output compliance_pubkey_x;
    signal output compliance_pubkey_y;
    signal output leaf;
    signal output eph_x;
    signal output value;
    signal output asset_id;
    signal output ct[5];

    bound_params_hash <== bound_params_hash_in;
    compliance_pubkey_x <== compliance_pubkey_x_in;
    compliance_pubkey_y <== compliance_pubkey_y_in;

    component compliance_pk = SubgroupPoint();
    compliance_pk.p <== [compliance_pubkey_x_in, compliance_pubkey_y_in];
    compliance_pk.eighth <== compliance_pk_eighth;

    component nk_point = SubgroupPoint();
    nk_point.p <== nk_pub;
    nk_point.eighth <== nk_pub_eighth;
    _ <== nk_point.out[1];

    component address = AddressOwner();
    address.is_account <== is_account;
    address.ak <== ak;
    address.ak_eighth <== ak_eighth;
    address.handle <== handle;
    address.nk_x <== nk_point.out[0];
    address.owner_tag <== owner_tag;
    note[5] === address.owner;
    note[7] === 0;

    component words = TimelockWords();
    words.rule_words <== rule_words;
    component conditions = RuleHash(kindTimelock());
    conditions.rule_words <== rule_words;

    component minted = MintSelfUnderRule();
    minted.note <== note;
    minted.eph_bits <== eph_bits;
    minted.k <== compliance_pk.out;
    minted.nk_x <== nk_point.out[0];
    minted.rule <== conditions.out;
    leaf <== minted.leaf;
    eph_x <== minted.eph_x;
    value <== note[4];
    asset_id <== note[1];
    ct <== minted.ct;
}
