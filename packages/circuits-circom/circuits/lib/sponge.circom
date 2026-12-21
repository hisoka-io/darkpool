// SPDX-License-Identifier: Apache-2.0
pragma circom 2.2.3;

include "poseidon2.circom";

// assumes TAG < 2^64 (compile-time assert); ensures out = H(TAG, in): state [0, 0, 0, N * 2^64 + TAG], absorb 3 words per permutation, a short or empty last block still permutes, out = state[0].
template Hash(TAG, N) {
    assert(TAG >= 0 && TAG < 2 ** 64);
    assert(N >= 0);
    signal input in[N];
    signal output out;

    var NP = N == 0 ? 1 : (N + 2) \ 3;
    component p[NP];
    var prev;
    for (var c = 0; c < NP; c++) {
        p[c] = Poseidon2Perm();
        for (var j = 0; j < 4; j++) {
            if (c == 0) {
                prev = j == 3 ? N * 2 ** 64 + TAG : 0;
            } else {
                prev = p[c - 1].out[j];
            }
            if (j < 3 && 3 * c + j < N) {
                p[c].in[j] <== prev + in[3 * c + j];
            } else {
                p[c].in[j] <== prev;
            }
        }
    }
    out <== p[NP - 1].out[0];
}

// assumes pick is 0 or 1, TAG_A and TAG_B < 2^64 (compile-time assert); ensures out = pick ? H(TAG_B, b) : H(TAG_A, a) with one permutation.
template Hash3Or3(TAG_A, TAG_B) {
    assert(TAG_A >= 0 && TAG_A < 2 ** 64);
    assert(TAG_B >= 0 && TAG_B < 2 ** 64);
    signal input pick;
    signal input a[3];
    signal input b[3];
    signal output out;

    signal w[3];
    component p = Poseidon2Perm();
    for (var i = 0; i < 3; i++) {
        w[i] <== a[i] + pick * (b[i] - a[i]);
        p.in[i] <== w[i];
    }
    p.in[3] <== 3 * 2 ** 64 + TAG_A + pick * (TAG_B - TAG_A);
    out <== p.out[0];
}

// assumes TAG < 2^64 (compile-time assert), N >= 1; ensures out[i] = word i mod 3 of the state after permutation i \ 3 + 1 of [cek, seed, 0, TAG], blocks chained.
template Keystream(TAG, N) {
    assert(TAG >= 0 && TAG < 2 ** 64);
    assert(N >= 1);
    signal input cek;
    signal input seed;
    signal output out[N];

    var NP = (N + 2) \ 3;
    component p[NP];
    for (var c = 0; c < NP; c++) {
        p[c] = Poseidon2Perm();
        if (c == 0) {
            p[c].in[0] <== cek;
            p[c].in[1] <== seed;
            p[c].in[2] <== 0;
            p[c].in[3] <== TAG;
        } else {
            p[c].in <== p[c - 1].out;
        }
    }
    for (var i = 0; i < N; i++) out[i] <== p[i \ 3].out[i % 3];
}

// assumes as Keystream; ensures ct[i] = pt[i] + Keystream(TAG, N)(cek, seed)[i] in the field.
template Encrypt(TAG, N) {
    signal input cek;
    signal input seed;
    signal input pt[N];
    signal output ct[N];

    signal ks[N] <== Keystream(TAG, N)(cek, seed);
    for (var i = 0; i < N; i++) ct[i] <== pt[i] + ks[i];
}
