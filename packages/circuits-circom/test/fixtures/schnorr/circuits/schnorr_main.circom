// SPDX-License-Identifier: Apache-2.0
pragma circom 2.2.3;

include "lib/schnorr.circom";

// assumes nothing; ensures out = p under the subgroup tag with no constraint: stands in for SubgroupPoint in a test, never in a circuit
template SchnorrTagOnly() {
    signal input p[2];
    signal output {subgroup} out[2];
    out <== p;
}

// assumes ak has prime order n; ensures SchnorrVerify on ak: the template alone, its tag given without the check
template SchnorrAlone() {
    signal input ak[2];
    signal input sig_r[2];
    signal input sig_z_bits[252];
    signal input m;
    component key = SchnorrTagOnly();
    key.p <== ak;
    component verify = SchnorrVerify();
    verify.ak <== key.out;
    verify.sig_r <== sig_r;
    verify.sig_z_bits <== sig_z_bits;
    verify.m <== m;
}

// assumes nothing; ensures ak has prime order n and SchnorrVerify on ak: the template behind the check its tag asks for
template SchnorrChecked() {
    signal input ak[2];
    signal input ak_eighth[2];
    signal input sig_r[2];
    signal input sig_z_bits[252];
    signal input m;
    component key = SubgroupPoint();
    key.p <== ak;
    key.eighth <== ak_eighth;
    component verify = SchnorrVerify();
    verify.ak <== key.out;
    verify.sig_r <== sig_r;
    verify.sig_z_bits <== sig_z_bits;
    verify.m <== m;
}
