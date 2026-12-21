// SPDX-License-Identifier: Apache-2.0
pragma circom 2.2.3;

include "lib/jubjub.circom";

// assumes nothing; ensures out = p under the subgroup tag with no constraint: stands in for SubgroupPoint in a test, never in a circuit
template JubjubTagOnly() {
    signal input p[2];
    signal output {subgroup} out[2];
    out <== p;
}

// assumes every u[i] is 0 or 1 and p has prime order n; ensures out = [2^251 + 1 + u]p: ScalarMul alone, the tag given without the check
template ScalarMulAlone() {
    signal input u[252];
    signal input p[2];
    signal output out[2];
    component tag = JubjubTagOnly();
    tag.p <== p;
    component mul = ScalarMul();
    mul.u <== u;
    mul.p <== tag.out;
    out <== mul.out;
}

// assumes every u[i] is 0 or 1; ensures p has prime order n and out = [2^251 + 1 + u]p: ScalarMul behind the check its tag asks for
template ScalarMulChecked() {
    signal input u[252];
    signal input p[2];
    signal input eighth[2];
    signal output out[2];
    component key = SubgroupPoint();
    key.p <== p;
    key.eighth <== eighth;
    component mul = ScalarMul();
    mul.u <== u;
    mul.p <== key.out;
    out <== mul.out;
}
