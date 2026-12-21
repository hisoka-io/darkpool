// SPDX-License-Identifier: Apache-2.0
pragma circom 2.2.3;

// assumes nothing; ensures flag is 0 or 1 and out = flag * inv for a free inv: Probe without its inverse check
template Unchecked() {
    signal input in;
    signal input flag;
    signal output out;
    signal inv <-- 1; // free on purpose, the fault under test
    flag * (flag - 1) === 0;
    out <== flag * inv;
}
