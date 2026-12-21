// SPDX-License-Identifier: Apache-2.0
pragma circom 2.2.3;

// assumes nothing; ensures in is 0 or 1
template Bool() {
    signal input in;
    in * (in - 1) === 0;
}

// assumes N <= 254; ensures out is boolean and little-endian with sum(out[i] * 2^i) = in, so in < 2^N and out is its one split
template Bits(N) {
    assert(N <= 254);
    signal input in;
    signal output out[N];
    var acc = 0;
    var weight = 1;
    for (var i = 0; i < N; i++) {
        out[i] <-- (in >> i) & 1; // one solution: booleans with weighted sum in, and that sum is below 2^N <= 2^254 < r, so it cannot wrap
        out[i] * (out[i] - 1) === 0;
        acc += out[i] * weight;
        weight += weight;
    }
    acc === in;
}

// assumes N <= 254; ensures in < 2^N
template Range(N) {
    signal input in;
    component split = Bits(N);
    split.in <== in;
    _ <== split.out;
}

// assumes every in[i] is 0 or 1, N <= 255 and C < 2^N; ensures sum(in[i] * 2^i) <= C over the integers
template BitsLeConst(N, C) {
    assert(N <= 255);
    if (N < 255) {
        assert((C >> N) == 0);
    }
    signal input in[N];
    var low = N;
    var ones = 0;
    for (var i = N - 1; i >= 0; i--) {
        if (((C >> i) & 1) == 0) {
            low = i;
        }
    }
    for (var i = N - 1; i >= low; i--) {
        ones += (C >> i) & 1;
    }
    signal eq[ones + 1];
    eq[0] <== 1;
    var k = 0;
    var zeros = 0;
    var open = 0;
    for (var i = N - 1; i >= low; i--) {
        if (((C >> i) & 1) == 1) {
            if (open == 1) {
                eq[k] * zeros === 0;
                zeros = 0;
                open = 0;
            }
            eq[k + 1] <== eq[k] * in[i];
            k++;
        } else {
            zeros += in[i];
            open = 1;
        }
    }
    if (open == 1) {
        eq[k] * zeros === 0;
    }
}

// assumes nothing; ensures out is boolean and little-endian, the 255 bits of the one integer below r that equals in
template CanonicalBits255() {
    signal input in;
    signal output out[255];
    var acc = 0;
    var weight = 1;
    for (var i = 0; i < 255; i++) {
        out[i] <-- (in >> i) & 1; // one solution: booleans with weighted sum in mod r that BitsLeConst keeps at most r - 1 over the integers
        out[i] * (out[i] - 1) === 0;
        acc += out[i] * weight;
        weight += weight;
    }
    acc === in;
    BitsLeConst(255, -1)(out);
}

// assumes nothing; ensures in != 0
template NonZero() {
    signal input in;
    signal inv <-- in != 0 ? 1 / in : 0; // one solution: inv * in = 1 gives inv = 1 / in, and has none when in is 0
    inv * in === 1;
}

// assumes nothing; ensures out = 1 when in is 0 and out = 0 otherwise
template IsZero() {
    signal input in;
    signal output out;
    signal inv <-- in != 0 ? 1 / in : 0; // in != 0 forces out = 0 and inv = 1 / in; in = 0 gives out = 1 for any inv, which nothing else reads
    out <== 1 - in * inv;
    in * out === 0;
}

// assumes nothing; ensures out = 1 when a equals b and out = 0 otherwise
template IsEqual() {
    signal input a;
    signal input b;
    signal output out;
    component diff = IsZero();
    diff.in <== a - b;
    out <== diff.out;
}

// assumes s is 0 or 1; ensures out = a when s is 0 and out = b when s is 1
template Mux() {
    signal input s;
    signal input a;
    signal input b;
    signal output out;
    out <== a + s * (b - a);
}

// assumes a < 2^N, b < 2^N and N <= 252; ensures out = 1 when a >= b and out = 0 otherwise
template GreaterEq(N) {
    assert(N <= 252);
    signal input a;
    signal input b;
    signal output out;
    signal bit[N + 1] <== Bits(N + 1)(a - b + 2 ** N);
    out <== bit[N];
}

// assumes nothing; ensures every in[i] is 0 or 1 and out = in
template ScalarBits() {
    signal input in[252];
    signal output out[252];
    for (var i = 0; i < 252; i++) {
        in[i] * (in[i] - 1) === 0;
        out[i] <== in[i];
    }
}
