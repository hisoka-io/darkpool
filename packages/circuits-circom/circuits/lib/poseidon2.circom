// SPDX-License-Identifier: Apache-2.0
pragma circom 2.2.3;

include "gen/poseidon2_const.circom";

// Poseidon2: A Faster Version of the Poseidon Hash Function (eprint 2023/323).
// assumes nothing; ensures out = Poseidon2 t = 4, d = 5, RF = 8, RP = 56 over BLS12-381 Fr of in: M4 once, 4 full, 56 partial, 4 full rounds.
template Poseidon2Perm() {
    signal input in[4];
    signal output out[4];

    var RF = 8;
    var RP = 56;
    var NSBOX = RF * 4 + RP;
    var DIAG[4] = poseidon2Diag();
    var RC[64][4] = poseidon2Rc();

    signal x2[NSBOX];
    signal x4[NSBOX];
    signal x5[NSBOX];

    var s[4];
    var m[4];
    var k = 0;
    var tot;

    for (var i = 0; i < 4; i++) s[i] = in[i];
    m = [5 * s[0] + 7 * s[1] + s[2] + 3 * s[3], 4 * s[0] + 6 * s[1] + s[2] + s[3], s[0] + 3 * s[1] + 5 * s[2] + 7 * s[3], s[0] + s[1] + 4 * s[2] + 6 * s[3]];
    s = m;

    for (var r = 0; r < RF + RP; r++) {
        if (r < RF / 2 || r >= RF / 2 + RP) {
            for (var i = 0; i < 4; i++) {
                x2[k] <== (s[i] + RC[r][i]) * (s[i] + RC[r][i]);
                x4[k] <== x2[k] * x2[k];
                x5[k] <== x4[k] * (s[i] + RC[r][i]);
                s[i] = x5[k];
                k++;
            }
            m = [5 * s[0] + 7 * s[1] + s[2] + 3 * s[3], 4 * s[0] + 6 * s[1] + s[2] + s[3], s[0] + 3 * s[1] + 5 * s[2] + 7 * s[3], s[0] + s[1] + 4 * s[2] + 6 * s[3]];
            s = m;
        } else {
            x2[k] <== (s[0] + RC[r][0]) * (s[0] + RC[r][0]);
            x4[k] <== x2[k] * x2[k];
            x5[k] <== x4[k] * (s[0] + RC[r][0]);
            s[0] = x5[k];
            k++;
            tot = s[0] + s[1] + s[2] + s[3];
            for (var i = 0; i < 4; i++) s[i] = s[i] * DIAG[i] + tot;
        }
    }

    for (var i = 0; i < 4; i++) out[i] <== s[i];
}
