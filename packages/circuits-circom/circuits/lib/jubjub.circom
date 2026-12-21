// SPDX-License-Identifier: Apache-2.0
pragma circom 2.2.3;

include "gen/jubjub_tables.circom";

// Curve formulas: Sapling protocol specification, appendix A.3.3.

// assumes nothing; ensures p = [ey, ex] is on the curve -ex^2 + ey^2 = 1 + d ex^2 ey^2
template OnCurve() {
    signal input p[2];
    var ex = p[1];
    var ey = p[0];
    signal xx <== ex * ex;
    signal yy <== ey * ey;
    xx * (jubjubD() * yy) === yy - xx - 1;
}

// assumes p and q on the curve; ensures out = p + q for every such pair (d is not a square, so neither denominator is 0)
template EdAdd() {
    signal input p[2];
    signal input q[2];
    signal output out[2];
    var ex1 = p[1];
    var ey1 = p[0];
    var ex2 = q[1];
    var ey2 = q[0];
    signal cross <== (ex1 + ey1) * (ex2 + ey2);
    signal a <== ex1 * ey2;
    signal b <== ey1 * ex2;
    signal c <== jubjubD() * a * b;
    // unique: 1 + c is not 0 for two points of the curve
    out[1] <-- (1 + c) != 0 ? (a + b) / (1 + c) : 0;
    out[1] * (1 + c) === a + b;
    // unique: 1 - c is not 0 for two points of the curve
    out[0] <-- (1 - c) != 0 ? (cross - a - b) / (1 - c) : 0;
    out[0] * (1 - c) === cross - a - b;
}

// assumes p on the curve; ensures out = [2]p for every such p (on the curve 1 + d ex^2 ey^2 = ey^2 - ex^2, so d drops out)
template EdDouble() {
    signal input p[2];
    signal output out[2];
    var ex = p[1];
    var ey = p[0];
    signal sq <== (ex + ey) * (ex + ey);
    signal xx <== ex * ex;
    signal yy <== ey * ey;
    // unique: yy - xx = 1 + d ex^2 ey^2 is not 0 on the curve
    out[1] <-- (yy - xx) != 0 ? (sq - xx - yy) / (yy - xx) : 0;
    out[1] * (yy - xx) === sq - xx - yy;
    // unique: 2 - yy + xx = 1 - d ex^2 ey^2 is not 0 on the curve
    out[0] <-- (2 - yy + xx) != 0 ? (xx + yy) / (2 - yy + xx) : 0;
    out[0] * (2 - yy + xx) === xx + yy;
}

// assumes nothing; ensures p is on the curve and out = [8]p, which lies in the subgroup of prime order n (the group is cyclic of order 8n)
template EdTimesEight() {
    signal input p[2];
    signal output out[2];
    component on = OnCurve();
    on.p <== p;
    component dbl[3];
    for (var i = 0; i < 3; i++) {
        dbl[i] = EdDouble();
        if (i == 0) {
            dbl[i].p <== p;
        } else {
            dbl[i].p <== dbl[i - 1].out;
        }
    }
    out <== dbl[2].out;
}

// assumes p in the subgroup of prime order n; ensures p is not the identity (in that subgroup only the identity has ex = 0)
template NotIdentity() {
    signal input p[2];
    signal inv;
    _ <== p[0];
    // unique: the inverse of the ex of p
    inv <-- p[1] != 0 ? 1 / p[1] : 0;
    inv * p[1] === 1;
}

// assumes nothing; ensures eighth is on the curve, [8]eighth = p and p is not the identity, so p has prime order n; out = p under the subgroup tag, which no other template sets
template SubgroupPoint() {
    signal input p[2];
    signal input eighth[2];
    signal output {subgroup} out[2];
    component oct = EdTimesEight();
    oct.p <== eighth;
    p[0] === oct.out[0];
    p[1] === oct.out[1];
    component nz = NotIdentity();
    nz.p <== p;
    out <== p;
}

// assumes enable is 0 or 1; ensures eighth is on the curve and, when enable = 1, [8]eighth = p and p is not the identity (prime order n); enable = 0 leaves p free; no tag, so p cannot reach ScalarMul
template GatedSubgroupPoint() {
    signal input enable;
    signal input p[2];
    signal input eighth[2];
    component oct = EdTimesEight();
    oct.p <== eighth;
    enable * (p[0] - oct.out[0]) === 0;
    enable * (p[1] - oct.out[1]) === 0;
    signal inv;
    // unique when enable = 1: the inverse of the ex of p; when enable = 0 only 0 passes unless that ex is 0, and nothing else reads inv
    inv <-- p[1] != 0 ? enable / p[1] : 0;
    inv * p[1] === enable;
}

// assumes p on the curve with odd order above 1, so ex != 0 and ey != 1; ensures out = [u, v], the point of v^2 = u^3 + A u^2 + u that p maps to
template EdToMont() {
    signal input p[2];
    signal output out[2];
    var ex = p[1];
    var ey = p[0];
    // unique: 1 - ey is not 0 because p is not the identity
    out[0] <-- (1 - ey) != 0 ? (1 + ey) / (1 - ey) : 0;
    out[0] * (1 - ey) === 1 + ey;
    // unique: ex is not 0 because p is neither the identity nor the point of order 2
    out[1] <-- ex != 0 ? jubjubMontScale() * out[0] / ex : 0;
    out[1] * ex === jubjubMontScale() * out[0];
}

// assumes m = [u, v] is a Montgomery point of odd order above 1, so v != 0; ensures out = [ey, ex], the Edwards point m maps to
template MontToEd() {
    signal input m[2];
    signal output out[2];
    // unique: v is 0 only at the point of order 2
    out[1] <-- m[1] != 0 ? jubjubMontScale() * m[0] / m[1] : 0;
    out[1] * m[1] === jubjubMontScale() * m[0];
    // unique: no curve point has u = -1 (A - 2 is not a square)
    out[0] <-- (m[0] + 1) != 0 ? (m[0] - 1) / (m[0] + 1) : 0;
    out[0] * (m[0] + 1) === m[0] - 1;
}

// assumes a and b are Montgomery points, neither equal nor opposite, that is a[0] != b[0]; ensures out = a + b
template MontAdd() {
    signal input a[2];
    signal input b[2];
    signal output out[2];
    signal lam;
    // unique: the slope of the chord through a and b, as b[0] - a[0] is not 0
    lam <-- (b[0] - a[0]) != 0 ? (b[1] - a[1]) / (b[0] - a[0]) : 0;
    lam * (b[0] - a[0]) === b[1] - a[1];
    out[0] <== lam * lam - jubjubMontA() - a[0] - b[0];
    out[1] <== lam * (a[0] - out[0]) - a[1];
}

// assumes a is a Montgomery point with a[1] != 0, that is not of order 2; ensures out = [2]a
template MontDouble() {
    signal input a[2];
    signal output out[2];
    signal uu <== a[0] * a[0];
    signal lam;
    // unique: the slope of the tangent at a, as 2 a[1] is not 0
    lam <-- a[1] != 0 ? (3 * uu + 2 * jubjubMontA() * a[0] + 1) / (2 * a[1]) : 0;
    lam * (2 * a[1]) === 3 * uu + 2 * jubjubMontA() * a[0] + 1;
    out[0] <== lam * lam - jubjubMontA() - 2 * a[0];
    out[1] <== lam * (a[0] - out[0]) - a[1];
}

// assumes a and q are Montgomery points with a != q, a != -q, a + q != a and a + q != -a; ensures out = (a + q) + a, with ur the u of a + q and its v never computed
template MontDoubleAdd() {
    signal input a[2];
    signal input q[2];
    signal output out[2];
    signal l1;
    // unique: the slope of the chord through a and q, as a[0] - q[0] is not 0
    l1 <-- (a[0] - q[0]) != 0 ? (a[1] - q[1]) / (a[0] - q[0]) : 0;
    l1 * (a[0] - q[0]) === a[1] - q[1];
    signal ur <== l1 * l1 - jubjubMontA() - a[0] - q[0];
    signal l2;
    // unique: the slope of the chord through a and a + q, equal to 2 a[1] / (a[0] - ur) - l1, as a[0] - ur is not 0
    l2 <-- (a[0] - ur) != 0 ? 2 * a[1] / (a[0] - ur) - l1 : 0;
    (l2 + l1) * (a[0] - ur) === 2 * a[1];
    out[0] <== l2 * l2 - jubjubMontA() - ur - a[0];
    out[1] <== l2 * (a[0] - out[0]) - a[1];
}

// assumes every b[i] is 0 or 1; ensures out = T[b[0] + 2 b[1] + 4 b[2]]
template Window8(T) {
    signal input b[3];
    signal output out[2];
    signal b12 <== b[1] * b[2];
    var pick[4] = [1 - b[1] - b[2] + b12, b[1] - b12, b[2] - b12, b12];
    var even[2] = [0, 0];
    var step[2] = [0, 0];
    for (var k = 0; k < 4; k++) {
        for (var i = 0; i < 2; i++) {
            even[i] += pick[k] * T[2 * k][i];
            step[i] += pick[k] * (T[2 * k + 1][i] - T[2 * k][i]);
        }
    }
    out[0] <== b[0] * step[0] + even[0];
    out[1] <== b[0] * step[1] + even[1];
}

// assumes every u[i] is 0 or 1; ensures out = [2^251 + 1 + u]G for u = sum of u[i] 2^i, which is the identity when 2^251 + 1 + u = 0 mod n. Window j adds [(2 w_j - 7) 8^j]H with w_j = u[3j] + 2 u[3j+1] + 4 u[3j+2] and H = [1/2]G; table row 83 also carries [2^253 + 1]H. Before the incomplete addition of window j (1 to 82) the sum is [s]H with s odd and |s| <= 8^j - 1, and the term is [t]H with 8^j <= |t| <= 7 * 8^j, so |s + t| and |s - t| both lie between 1 and 8^(j+1) - 1 <= 8^83 - 1 < n: the two points are neither equal nor opposite and neither is the identity. Window 83 is added with the complete law.
template ScalarBaseG() {
    signal input u[252];
    signal output out[2];
    var T[84][8][2] = jubjubBaseTable();
    component win[84];
    for (var j = 0; j < 84; j++) {
        win[j] = Window8(T[j]);
        for (var i = 0; i < 3; i++) {
            win[j].b[i] <== u[3 * j + i];
        }
    }
    component acc[82];
    for (var j = 1; j < 83; j++) {
        acc[j - 1] = MontAdd();
        if (j == 1) {
            acc[j - 1].a <== win[0].out;
        } else {
            acc[j - 1].a <== acc[j - 2].out;
        }
        acc[j - 1].b <== win[j].out;
    }
    component low = MontToEd();
    low.m <== acc[81].out;
    component sum = EdAdd();
    sum.p <== low.out;
    sum.q <== win[83].out;
    out <== sum.out;
}

// assumes every u[i] is 0 or 1 and p has prime order n, which the subgroup tag of SubgroupPoint stands for; ensures out = [2^251 + 1 + u]p for u = sum of u[i] 2^i, which is the identity when 2^251 + 1 + u = 0 mod n. With u = 4t + 2 u[1] + u[0] the ladder starts at [2]p and takes the 250 bits of t from the top: step i turns [k]p into [2k + 1]p or [2k - 1]p as (acc + q) + acc with q = p or -p. Before step i, k = 2 (i = 0) or 2^i + 1 <= k <= 3 * 2^i - 1, so 2 <= k and 2k + 1 <= 3 * 2^250 - 1 < n: none of k - 1, k, k + 1, 2k - 1, 2k + 1 is 0 mod n, so no incomplete step meets equal or opposite points or the identity. The ladder ends at [2^250 + 2t + 1]p; the last two bits use the complete law: [2]acc + (2 u[1] - 1)p, then + u[0] p.
template ScalarMul() {
    signal input u[252];
    signal input {subgroup} p[2];
    signal output out[2];
    component base = EdToMont();
    base.p <== p;
    component start = MontDouble();
    start.a <== base.out;
    component step[250];
    signal vq[250];
    for (var i = 0; i < 250; i++) {
        vq[i] <== (2 * u[251 - i] - 1) * base.out[1];
        step[i] = MontDoubleAdd();
        if (i == 0) {
            step[i].a <== start.out;
        } else {
            step[i].a <== step[i - 1].out;
        }
        step[i].q[0] <== base.out[0];
        step[i].q[1] <== vq[i];
    }
    component high = MontToEd();
    high.m <== step[249].out;
    component twice = EdDouble();
    twice.p <== high.out;
    signal signed_ex <== (2 * u[1] - 1) * p[1];
    component odd = EdAdd();
    odd.p <== twice.out;
    odd.q[0] <== p[0];
    odd.q[1] <== signed_ex;
    signal last[2];
    last[0] <== u[0] * (p[0] - 1) + 1;
    last[1] <== u[0] * p[1];
    component sum = EdAdd();
    sum.p <== odd.out;
    sum.q <== last;
    out <== sum.out;
}
