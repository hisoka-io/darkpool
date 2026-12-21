// SPDX-License-Identifier: Apache-2.0
pragma circom 2.2.3;

include "lib/jubjub.circom";

// assumes nothing; ensures nothing: must not compile, because p reaches ScalarMul without the subgroup tag
template ScalarMulUntagged() {
    signal input u[252];
    signal input p[2];
    signal output out[2];
    component mul = ScalarMul();
    mul.u <== u;
    mul.p <== p;
    out <== mul.out;
}
