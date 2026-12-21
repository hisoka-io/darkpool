// SPDX-License-Identifier: Apache-2.0
pragma circom 2.2.3;

include "field.circom";
include "sponge.circom";
include "tags.circom";
include "jubjub.circom";

// Efficient Signature Generation by Smart Cards (Journal of Cryptology 4, 1991): the commitment is recomputed from the response and the challenge.
// assumes ak is a SubgroupPoint output, so it has prime order n; ensures every sig_z_bits[i] is 0 or 1 and sig_r = [2^251 + 1 + z]G - [2^251 + 1 + u_e]ak, z = sum of sig_z_bits[i] * 2^i, u_e = c mod 2^252 for the integer c below r with c = H(0, [schnorrDomain(), sig_r[0], sig_r[1], ak[0], ak[1], m]).
template SchnorrVerify() {
    signal input {subgroup} ak[2];
    signal input sig_r[2];
    signal input sig_z_bits[252];
    signal input m;

    signal z[252] <== ScalarBits()(sig_z_bits);
    signal c <== Hash(0, 6)([schnorrDomain(), sig_r[0], sig_r[1], ak[0], ak[1], m]);
    signal c_bits[255] <== CanonicalBits255()(c);
    signal u_e[252];
    for (var i = 0; i < 252; i++) u_e[i] <== c_bits[i];
    signal z_g[2] <== ScalarBaseG()(z);
    signal e_ak[2] <== ScalarMul()(u_e, ak);
    signal r_calc[2] <== EdAdd()(z_g, [e_ak[0], -e_ak[1]]);
    sig_r[0] === r_calc[0];
    sig_r[1] === r_calc[1];
}
