// SPDX-License-Identifier: Apache-2.0
pragma circom 2.2.3;

include "sponge.circom";

// assumes nothing; ensures bit is 0 or 1, out = cur and bit = 0 when sib = 0, else out = H(0, [l, r, LEVEL]) with (l, r) = bit ? (sib, cur) : (cur, sib).
template LeanLevel(LEVEL) {
    signal input cur;
    signal input sib;
    signal input bit;
    signal output out;

    bit * (bit - 1) === 0;
    signal left <== cur + bit * (sib - cur);

    signal node <== Hash(0, 3)([left, cur + sib - left, LEVEL]);

    signal inv <-- sib != 0 ? 1 / sib : 0; // skip below is [sib == 0] for every inv: sib != 0 forces inv = 1 / sib, sib = 0 leaves inv free and skip = 1.
    signal skip <== 1 - sib * inv;
    sib * skip === 0;
    skip * bit === 0;

    out <== node + skip * (cur - node);
}

// assumes D <= 252; ensures index < 2^D, the path bits are the little-endian bits of index, root is the lean root of leaf at index.
template LeanRoot(D) {
    assert(D <= 252);
    signal input leaf;
    signal input index;
    signal input path[D];
    signal output root;

    signal bit[D];
    var packed = 0;
    var weight = 1;
    for (var i = 0; i < D; i++) {
        bit[i] <-- (index >> i) & 1; // LeanLevel makes it boolean and index === packed fixes it: D boolean bits sum below 2^D < r, one binary form.
        packed += bit[i] * weight;
        weight += weight;
    }
    index === packed;

    signal cur[D + 1];
    cur[0] <== leaf;
    for (var i = 0; i < D; i++) {
        cur[i + 1] <== LeanLevel(i)(cur[i], path[i], bit[i]);
    }
    root <== cur[D];
}

// assumes bit is boolean and is the caller's one split of the slot; ensures root = fold of H(0, [l, r, i]) over every level with (l, r) = bit[i] ? (path[i], cur) : (cur, path[i]).
template SparseRoot(D) {
    signal input leaf;
    signal input bit[D];
    signal input path[D];
    signal output root;

    signal cur[D + 1];
    signal left[D];
    cur[0] <== leaf;
    for (var i = 0; i < D; i++) {
        left[i] <== cur[i] + bit[i] * (path[i] - cur[i]);
        cur[i + 1] <== Hash(0, 3)([left[i], cur[i] + path[i] - left[i], i]);
    }
    root <== cur[D];
}
