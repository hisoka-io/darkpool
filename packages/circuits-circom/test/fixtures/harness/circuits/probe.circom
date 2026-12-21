// SPDX-License-Identifier: Apache-2.0
pragma circom 2.2.3;

// assumes nothing; ensures flag is 0 or 1, in != 0 and out = flag / in
template Probe() {
    signal input in;
    signal input flag;
    signal output out;
    signal inv <-- in != 0 ? 1 / in : 0; // inv * in === 1 has the one solution 1 / in
    inv * in === 1;
    flag * (flag - 1) === 0;
    out <== flag * inv;
}

// assumes nothing; ensures out = Probe(in, flag) and square = (2 * in + 7)^2; spare is in no constraint
template Wrap() {
    signal input in;
    signal input flag;
    signal input spare;
    signal output out;
    signal output square;
    signal step <== 7;
    component p = Probe();
    p.in <== in;
    p.flag <== flag;
    out <== p.out;
    signal lin <== 2 * in + step;
    square <== lin * lin;
}

// assumes nothing; ensures in != 0
template Relay() {
    signal input in;
    component q = Probe();
    q.in <== in;
    q.flag <== 1;
    _ <== q.out;
}
