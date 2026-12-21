// SPDX-License-Identifier: Apache-2.0
pragma circom 2.2.3;

include "field.circom";
include "sponge.circom";
include "tags.circom";

// assumes nothing; ensures out = H(KS_ACCOUNT, [slot, acc_secret])
template KsAccountId() {
    signal input slot;
    signal input acc_secret;
    signal output out;
    component h = Hash(tagKsAccount(), 2);
    h.in[0] <== slot;
    h.in[1] <== acc_secret;
    out <== h.out;
}

// assumes nothing; ensures out = H(KS_KEY, [account_id, key[0], key[1]])
template KsKeyCommit() {
    signal input account_id;
    signal input key[2];
    signal output out;
    component h = Hash(tagKsKey(), 3);
    h.in[0] <== account_id;
    h.in[1] <== key[0];
    h.in[2] <== key[1];
    out <== h.out;
}

// assumes nothing; ensures out = H(KS_RECOVERY, [account_id, key[0], key[1]])
template KsRecoveryCommit() {
    signal input account_id;
    signal input key[2];
    signal output out;
    component h = Hash(tagKsRecovery(), 3);
    h.in[0] <== account_id;
    h.in[1] <== key[0];
    h.in[2] <== key[1];
    out <== h.out;
}

// assumes nothing; ensures out = H(KS_LEAF, leaf)
template KsLeafHash() {
    signal input leaf[6];
    signal output out;
    component h = Hash(tagKsLeaf(), 6);
    for (var i = 0; i < 6; i++) {
        h.in[i] <== leaf[i];
    }
    out <== h.out;
}

// assumes now < 2^64; ensures leaf[5] < 2^64 and live = (leaf[4] != 0 and now >= leaf[5]) ? leaf[4] : leaf[2]
template KsLiveSpendCommit() {
    signal input leaf[6];
    signal input now;
    signal output live;
    component eta_range = Range(64);
    eta_range.in <== leaf[5];
    component due = GreaterEq(64);
    due.a <== now;
    due.b <== leaf[5];
    component empty = IsZero();
    empty.in <== leaf[4];
    signal pending_live <== due.out * (1 - empty.out);
    component pick = Mux();
    pick.s <== pending_live;
    pick.a <== leaf[2];
    pick.b <== leaf[4];
    live <== pick.out;
}
