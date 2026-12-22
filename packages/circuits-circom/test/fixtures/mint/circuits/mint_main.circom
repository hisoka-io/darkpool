// SPDX-License-Identifier: Apache-2.0
pragma circom 2.2.3;

include "lib/mint.circom";

// assumes nothing; ensures out = p with the subgroup tag and no constraint: stands in for SubgroupPoint in a planted fault or a count, never in a circuit.
template MintTagOnly() {
    signal input p[2];
    signal output {subgroup} out[2];
    out <== p;
}

// assumes nothing; ensures k has prime order n: the key check every main below adds to its mint template.
template MintKeyMain() {
    signal input k[2];
    signal input k_eighth[2];

    component key = SubgroupPoint();
    key.p <== k;
    key.eighth <== k_eighth;
    _ <== key.out;
}

// assumes nothing; ensures k has prime order n and MintSelf on that key.
template MintSelfMain() {
    signal input note[9];
    signal input eph_bits[252];
    signal input k[2];
    signal input k_eighth[2];
    signal input nk_x;
    signal output leaf;
    signal output eph_x;
    signal output ct[5];

    component key = SubgroupPoint();
    key.p <== k;
    key.eighth <== k_eighth;
    component m = MintSelf();
    m.note <== note;
    m.eph_bits <== eph_bits;
    m.k <== key.out;
    m.nk_x <== nk_x;
    leaf <== m.leaf;
    eph_x <== m.eph_x;
    ct <== m.ct;
}

// assumes nothing; ensures k has prime order n and MintLeaf(0, 0) on that key with a caller's rule word.
template MintLeafRuleMain() {
    signal input note[9];
    signal input eph_bits[252];
    signal input k[2];
    signal input k_eighth[2];
    signal input nk_x;
    signal input rule;
    signal output leaf;
    signal output eph_x;
    signal output ct[5];

    component key = SubgroupPoint();
    key.p <== k;
    key.eighth <== k_eighth;
    component m = MintLeaf(0, 0);
    m.note <== note;
    m.eph_bits <== eph_bits;
    m.k <== key.out;
    m.rule <== rule;
    m.nk_x <== nk_x;
    leaf <== m.leaf;
    eph_x <== m.eph_x;
    ct <== m.ct;
    _ <== m.cek;
    _ <== m.eph_u;
}

// assumes nothing; ensures k has prime order n and MintSelfUnderRule on that key.
template MintSelfUnderRuleMain() {
    signal input note[9];
    signal input eph_bits[252];
    signal input k[2];
    signal input k_eighth[2];
    signal input nk_x;
    signal input rule;
    signal output leaf;
    signal output eph_x;
    signal output ct[5];

    component key = SubgroupPoint();
    key.p <== k;
    key.eighth <== k_eighth;
    component m = MintSelfUnderRule();
    m.note <== note;
    m.eph_bits <== eph_bits;
    m.k <== key.out;
    m.nk_x <== nk_x;
    m.rule <== rule;
    leaf <== m.leaf;
    eph_x <== m.eph_x;
    ct <== m.ct;
}

// assumes nothing; ensures k has prime order n and MintPartial on that key.
template MintPartialMain() {
    signal input note[9];
    signal input eph_bits[252];
    signal input k[2];
    signal input k_eighth[2];
    signal input nk_x;
    signal output core;
    signal output eph_x;
    signal output ct[5];

    component key = SubgroupPoint();
    key.p <== k;
    key.eighth <== k_eighth;
    component m = MintPartial();
    m.note <== note;
    m.eph_bits <== eph_bits;
    m.k <== key.out;
    m.nk_x <== nk_x;
    core <== m.core;
    eph_x <== m.eph_x;
    ct <== m.ct;
}

// assumes MEMO is 0 or 2; ensures k has prime order n and MintPayment(MEMO) on that key.
template MintPaymentMain(MEMO) {
    signal input note[9];
    signal input eph_bits[252];
    signal input k[2];
    signal input k_eighth[2];
    signal input payee_is_account;
    signal input payee_ak[2];
    signal input payee_ak_eighth[2];
    signal input payee_handle;
    signal input payee_nk_x;
    signal input payee_owner_tag;
    signal input payee_view[2];
    signal input payee_view_eighth[2];
    signal input memo[MEMO];
    signal output leaf;
    signal output eph_x;
    signal output tag;
    signal output cek_wrap;
    signal output ct[5 + MEMO];

    component key = SubgroupPoint();
    key.p <== k;
    key.eighth <== k_eighth;
    component m = MintPayment(MEMO);
    m.note <== note;
    m.eph_bits <== eph_bits;
    m.k <== key.out;
    m.payee_is_account <== payee_is_account;
    m.payee_ak <== payee_ak;
    m.payee_ak_eighth <== payee_ak_eighth;
    m.payee_handle <== payee_handle;
    m.payee_nk_x <== payee_nk_x;
    m.payee_owner_tag <== payee_owner_tag;
    m.payee_view <== payee_view;
    m.payee_view_eighth <== payee_view_eighth;
    m.memo <== memo;
    leaf <== m.leaf;
    eph_x <== m.eph_x;
    tag <== m.tag;
    cek_wrap <== m.cek_wrap;
    ct <== m.ct;
}

// assumes nothing; ensures k has prime order n and psi = H(PSI, [(ScalarMul(eph_bits, k))[0]]) with eph_bits taken as given, boolean or not.
template MintPsiProbe() {
    signal input eph_bits[252];
    signal input k[2];
    signal input k_eighth[2];
    signal output psi;

    component key = SubgroupPoint();
    key.p <== k;
    key.eighth <== k_eighth;
    component shared = ScalarMul();
    shared.u <== eph_bits;
    shared.p <== key.out;
    component bound = Psi();
    bound.cek <== shared.out[0];
    psi <== bound.psi;
}
