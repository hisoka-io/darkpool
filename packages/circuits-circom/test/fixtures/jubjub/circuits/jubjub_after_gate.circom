// SPDX-License-Identifier: Apache-2.0
pragma circom 2.2.3;

include "lib/jubjub.circom";

// assumes nothing; ensures nothing: must not compile, because GatedSubgroupPoint gives no tag
template ScalarMulAfterGate() {
    signal input u[252];
    signal input p[2];
    signal input eighth[2];
    signal output out[2];
    component gate = GatedSubgroupPoint();
    gate.enable <== 1;
    gate.p <== p;
    gate.eighth <== eighth;
    component mul = ScalarMul();
    mul.u <== u;
    mul.p <== gate.p;
    out <== mul.out;
}
