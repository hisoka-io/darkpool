#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Write circuits/lib/gen/jubjub_tables.circom from a twisted Edwards parameter file.

usage: gen_tables.py <path to edcurves.py> [output path]

The source holds R (the BLS12-381 scalar field order) and CURVES["jubjub"] = dict(a, d, h, n, g) with g = (Edwards x,
Edwards y). The script emits the curve constants the gadgets use (d, the Montgomery A, the scale of the Edwards to
Montgomery map) and the fixed-base table of ScalarBaseG: 84 windows of 3 bits over the base H = [1/2 mod n]G, window
value w standing for the odd digit 2w - 7. Rows 0..82 hold [(2w - 7) 8^j]H as Montgomery [u, v]; row 83 holds
[(2w - 7) 8^83]H + [2^253 + 1]H as [Edwards y, Edwards x], so the 84 selected entries add up to [2^251 + 1 + u]G.

Before writing, it refuses unless: the constants equal the published Jubjub values held below, G is on the curve,
[n]G is the identity, n is prime, the facts behind the gadgets' soundness arguments hold, and for a list of words u the
selected table entries add up to [2^251 + 1 + u]G as computed by the source file's own arithmetic.
"""
import hashlib
import importlib.util
import os
import sys

FIELD_ORDER = 0x73EDA753299D7D483339D80809A1D80553BDA402FFFE5BFEFFFFFFFF00000001
KNOWN_D = 0x2A9318E74BFA2B48F5FD9207E6BD7FD4292D7F6D37579D2601065FD6D6343EB1
KNOWN_N = 0x0E7DB4EA6533AFA906673B0101343B00A6682093CCC81082D0970E5ED6F72CB7
KNOWN_G_EX = 0x11DAFE5D23E1218086A365B99FBF3D3BE72F6AFD7D1F72623E6B071492D1122B
KNOWN_G_EY = 0x1D523CF1DDAB1A1793132E78C866C0C33E26BA5CC220FED7CC3F870E59D292AA
KNOWN_MONT_A = 40962
WINDOWS = 84
SCALAR_BITS = 3 * WINDOWS
OFFSET = (1 << 251) + 1


def refuse(msg):
    sys.exit(f"gen_tables: {msg}")


def load(path):
    spec = importlib.util.spec_from_file_location("curve_source", path)
    if spec is None or spec.loader is None:
        refuse(f"cannot load {path}")
    source = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(source)
    return source


class Curve:
    def __init__(self, r, a, d, n, g):
        self.r, self.a, self.d, self.n, self.g = r, a, d, n, g
        self.mont_a = 2 * (a + d) * pow(a - d, -1, r) % r
        root = sqrt_mod(4 * pow(a - d, -1, r) % r, r)
        if root is None:
            refuse("4 / (a - d) is not a square: no Montgomery form with B = 1")
        self.scale = min(root, r - root)

    def inv(self, x):
        return pow(x, -1, self.r)

    def on_curve(self, p):
        x, y = p
        return (self.a * x * x + y * y - 1 - self.d * x * x * y * y) % self.r == 0

    def add(self, p, q):
        (x1, y1), (x2, y2) = p, q
        k = self.d * x1 * x2 * y1 * y2 % self.r
        return ((x1 * y2 + y1 * x2) * self.inv(1 + k) % self.r, (y1 * y2 - self.a * x1 * x2) * self.inv(1 - k) % self.r)

    def neg(self, p):
        return ((-p[0]) % self.r, p[1])

    def mul(self, k, p):
        acc = (0, 1)
        while k:
            if k & 1:
                acc = self.add(acc, p)
            p = self.add(p, p)
            k >>= 1
        return acc

    def to_mont(self, p):
        x, y = p
        u = (1 + y) * self.inv(1 - y) % self.r
        return (u, self.scale * u * self.inv(x) % self.r)

    def from_mont(self, m):
        u, v = m
        return (self.scale * u * self.inv(v) % self.r, (u - 1) * self.inv(u + 1) % self.r)

    def on_mont(self, m):
        u, v = m
        return (v * v - u * u * u - self.mont_a * u * u - u) % self.r == 0


def legendre(x, r):
    return pow(x % r, (r - 1) // 2, r)


def sqrt_mod(x, r):
    x %= r
    if x == 0:
        return 0
    if legendre(x, r) != 1:
        return None
    s, t = 0, r - 1
    while t % 2 == 0:
        s, t = s + 1, t // 2
    z = 2
    while legendre(z, r) != r - 1:
        z += 1
    c, root, b, m = pow(z, t, r), pow(x, (t + 1) // 2, r), pow(x, t, r), s
    while b != 1:
        i, b2 = 0, b
        while b2 != 1:
            b2, i = b2 * b2 % r, i + 1
        g = pow(c, 1 << (m - i - 1), r)
        root, c, m = root * g % r, g * g % r, i
        b = b * c % r
    return root


def is_prime(n):
    if n < 2:
        return False
    small = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71]
    for p in small:
        if n % p == 0:
            return n == p
    s, t = 0, n - 1
    while t % 2 == 0:
        s, t = s + 1, t // 2
    for base in small:
        x = pow(base, t, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def check_constants(source, curve, cofactor):
    r, a, d, n, g = curve.r, curve.a, curve.d, curve.n, curve.g
    checks = [
        (r == FIELD_ORDER, "R is not the BLS12-381 scalar field order"),
        (a == r - 1, "a is not -1"),
        (d == KNOWN_D and d * 10241 % r == (-10240) % r, "d is not -10240/10241"),
        (n == KNOWN_N, "n is not the Jubjub subgroup order"),
        (cofactor == 8, "the cofactor is not 8"),
        (g == (KNOWN_G_EX, KNOWN_G_EY), "g is not the expected base point"),
        (curve.on_curve(g) and g != (0, 1), "g is not a point of the curve other than the identity"),
        (is_prime(n), "n is not prime"),
        (curve.mul(n, g) == (0, 1), "[n]G is not the identity"),
        (source.mul(source.CURVES["jubjub"], n, g) == (0, 1), "[n]G is not the identity in the source's arithmetic"),
        (legendre(a, r) == 1 and legendre(d, r) == r - 1, "the addition law is not complete (need a square, d non-square)"),
        (curve.mont_a == KNOWN_MONT_A, "the Montgomery A is not 40962"),
        ((curve.scale * curve.scale + curve.mont_a + 2) % r == 0, "scale^2 is not -(A + 2)"),
        (legendre(curve.mont_a * curve.mont_a - 4, r) == r - 1, "more than one point of order 2 (A^2 - 4 is a square)"),
        (legendre(curve.mont_a - 2, r) == r - 1, "a curve point with Montgomery u = -1 exists (A - 2 is a square)"),
        (8 ** (WINDOWS - 1) < n, "8^83 >= n: the fixed-base range argument fails"),
        (3 << 250 < n, "3 * 2^250 >= n: the ladder range argument fails"),
        ((1 << 251) < n < (1 << 252), "n is not between 2^251 and 2^252: some residue has no 252-bit word"),
    ]
    for ok, msg in checks:
        if not ok:
            refuse(msg)


def build_table(curve):
    n = curve.n
    half = curve.mul(pow(2, -1, n), curve.g)
    if curve.add(half, half) != curve.g:
        refuse("[2]H is not G")
    fold = curve.mul((1 << 253) + 1, half)
    table = []
    base = half
    for j in range(WINDOWS):
        two = curve.add(base, base)
        odd = {1: base}
        for k in (3, 5, 7):
            odd[k] = curve.add(odd[k - 2], two)
        row = []
        for w in range(8):
            digit = 2 * w - 7
            point = odd[digit] if digit > 0 else curve.neg(odd[-digit])
            if j < WINDOWS - 1:
                entry = curve.to_mont(point)
                if not curve.on_mont(entry) or entry[1] == 0 or curve.from_mont(entry) != point:
                    refuse(f"window {j} entry {w} has no sound Montgomery form")
            else:
                point = curve.add(point, fold)
                entry = (point[1], point[0])
            row.append(entry)
        table.append(row)
        four = curve.add(two, two)
        base = curve.add(four, four)
    return table


def table_sum(curve, table, u):
    acc = (0, 1)
    for j in range(WINDOWS):
        entry = table[j][(u >> (3 * j)) & 7]
        point = curve.from_mont(entry) if j < WINDOWS - 1 else (entry[1], entry[0])
        acc = curve.add(acc, point)
    return acc


def check_table(source, curve, table):
    n = curve.n
    zero_word = n - OFFSET
    top = (1 << SCALAR_BITS) - 1
    words = [0, 1, 2, 3, 7, top, zero_word, zero_word + 1, zero_word - 1, n, n - 1, top - n, 1 << 251, (1 << 251) - 1]
    for i in range(16):
        words.append(int.from_bytes(hashlib.sha256(b"jubjub table check %d" % i).digest(), "big") % (1 << SCALAR_BITS))
    jub = source.CURVES["jubjub"]
    for u in words:
        if table_sum(curve, table, u) != source.mul(jub, (OFFSET + u) % n, curve.g):
            refuse(f"table entries for u = {hex(u)} do not add up to [2^251 + 1 + u]G")
    if table_sum(curve, table, zero_word) != (0, 1):
        refuse("the word of the scalar 0 does not give the identity")
    for u in (0, 5, top - n):
        if table_sum(curve, table, u) != table_sum(curve, table, u + n):
            refuse(f"u = {hex(u)} and u + n do not give the same point")


def render(curve, table):
    lines = [
        "// SPDX-License-Identifier: Apache-2.0",
        "// Generated by scripts/gen_tables.py. Do not edit.",
        "pragma circom 2.2.3;",
        "",
        "function jubjubD() {",
        f"    return {hex(curve.d)};",
        "}",
        "",
        "function jubjubMontA() {",
        f"    return {curve.mont_a};",
        "}",
        "",
        "function jubjubMontScale() {",
        f"    return {hex(curve.scale)};",
        "}",
        "",
        "function jubjubBaseTable() {",
        f"    var t[{WINDOWS}][8][2] = [",
    ]
    for j, row in enumerate(table):
        sep = "," if j < WINDOWS - 1 else ""
        lines.append("        [" + ", ".join(f"[{hex(e[0])}, {hex(e[1])}]" for e in row) + "]" + sep)
    lines += ["    ];", "    return t;", "}", ""]
    return "\n".join(lines)


def main():
    if len(sys.argv) not in (2, 3):
        refuse("usage: gen_tables.py <path to edcurves.py> [output path]")
    source = load(sys.argv[1])
    jub = source.CURVES.get("jubjub") if hasattr(source, "CURVES") else None
    if jub is None or not hasattr(source, "R"):
        refuse("the source has no R or no CURVES[\"jubjub\"]")
    curve = Curve(source.R, jub["a"], jub["d"], jub["n"], tuple(jub["g"]))
    check_constants(source, curve, jub["h"])
    table = build_table(curve)
    check_table(source, curve, table)
    here = os.path.dirname(os.path.abspath(__file__))
    out = sys.argv[2] if len(sys.argv) == 3 else os.path.join(here, "..", "circuits", "lib", "gen", "jubjub_tables.circom")
    os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
    with open(out, "w", encoding="ascii") as f:
        f.write(render(curve, table))
    print(f"gen_tables: wrote {os.path.normpath(out)} ({WINDOWS} windows, constants and table checks passed)")


if __name__ == "__main__":
    main()
