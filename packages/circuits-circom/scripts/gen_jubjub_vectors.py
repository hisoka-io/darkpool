#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Write test/vectors/jubjub.json and test/faults/jubjub.json from a twisted Edwards parameter file.

usage: gen_jubjub_vectors.py <path to edcurves.py> [vectors path] [faults path]

Every expected point in the vectors is computed with the source file's own add and mul, so the circuits and the
TypeScript model in test/model/jubjub.ts are compared with arithmetic neither of them shares. Points are written as
[x, y] = [Edwards y, Edwards x]; a scalar word u stands for the scalar (2^251 + 1 + u) mod n.

The faults file lists one planted fault per check of circuits/lib/jubjub.circom. The script refuses to write unless
each fault's text occurs exactly once in that file.
"""
import importlib.util
import json
import os
import random
import sys

import gen_tables

HERE = os.path.dirname(os.path.abspath(__file__))
CIRCOM = os.path.join(HERE, "..", "circuits", "lib", "jubjub.circom")
OFFSET = (1 << 251) + 1
TOP = (1 << 252) - 1


def refuse(msg):
    sys.exit(f"gen_jubjub_vectors: {msg}")


if len(sys.argv) not in (2, 3, 4):
    refuse("usage: gen_jubjub_vectors.py <path to edcurves.py> [vectors path] [faults path]")
spec = importlib.util.spec_from_file_location("curve_source", sys.argv[1])
source = importlib.util.module_from_spec(spec)
spec.loader.exec_module(source)
JUB = source.CURVES["jubjub"]
R, N, G = source.R, JUB["n"], tuple(JUB["g"])
curve = gen_tables.Curve(R, JUB["a"], JUB["d"], N, G)
gen_tables.check_constants(source, curve, JUB["h"])

rng = random.Random(20261222)
add = lambda p, q: source.add(JUB, p, q)
mul = lambda k, p: source.mul(JUB, k % (8 * N), p)
neg = lambda p: ((-p[0]) % R, p[1])
howl = lambda p: [hex(p[1]), hex(p[0])]
word_scalar = lambda u: (OFFSET + u) % N


def scalar_words(s):
    k = s % N
    if k <= 1 << 251:
        k += N
    words = [k - OFFSET]
    if words[0] + N <= TOP:
        words.append(words[0] + N)
    assert all(0 <= u <= TOP and word_scalar(u) == s % N for u in words)
    return words


def random_curve_point():
    while True:
        y = rng.randrange(R)
        x = gen_tables.sqrt_mod((y * y - 1) * pow(JUB["d"] * y * y - JUB["a"], -1, R), R)
        if x:
            p = (x if rng.random() < 0.5 else R - x, y)
            assert source.on_curve(JUB, p)
            return p


def order(p):
    for k in (1, 2, 4, 8):
        if mul(k, p) == (0, 1):
            return k
    return None


while True:
    T8 = mul(N, random_curve_point())
    if order(T8) == 8:
        break
torsion = [mul(k, T8) for k in range(8)]
assert [order(t) for t in torsion] == [1, 8, 4, 8, 2, 8, 4, 8]
assert torsion[4] == (0, R - 1) and torsion[2][1] == 0 and torsion[6][1] == 0
assert all(mul(N, add(G, t)) != (0, 1) for t in torsion[1:]), "G + T is outside the subgroup for every T != O"

EIGHTH = pow(8, -1, N)
subgroup = {"g": G, "g2": mul(2, G), "p1": mul(rng.randrange(1, N), G), "p2": mul(rng.randrange(1, N), G), "minus_g": neg(G)}
for p in subgroup.values():
    assert source.on_curve(JUB, p) and mul(N, p) == (0, 1) and p != (0, 1)


def eighth_case(name, p):
    e = mul(EIGHTH, p)
    assert mul(8, e) == p
    return dict(name=name, p=howl(p), eighths=[howl(add(e, t)) for t in torsion])


def off_curve_points():
    out = [(2, 3), (0, 0), (1, 1), (G[0], (G[1] + 1) % R), ((G[0] + 1) % R, G[1])]
    for p in out:
        assert not source.on_curve(JUB, p)
    return out


def add_case(name, p, q):
    return dict(name=name, p=howl(p), q=howl(q), out=howl(add(p, q)))


def base_case(name, u):
    assert 0 <= u <= TOP
    return dict(name=name, u=hex(u), scalar=hex(word_scalar(u)), out=howl(mul(word_scalar(u), G)))


def mul_case(name, u, p):
    assert 0 <= u <= TOP
    return dict(name=name, u=hex(u), p=howl(p), out=howl(mul(word_scalar(u), p)))


zero_word = scalar_words(0)[0]
one_word = scalar_words(1)[0]
minus_one_word = scalar_words(N - 1)[0]
assert mul(word_scalar(zero_word), G) == (0, 1) and mul(word_scalar(one_word), G) == G
assert mul(word_scalar(minus_one_word), G) == neg(G)
pairs = [(0, N), (5, 5 + N), (TOP - N, TOP)]
assert all(b - a == N and b <= TOP for a, b in pairs)
edge_words = [
    ("u = 0", 0), ("u = 1", 1), ("u = 2", 2), ("u = 3", 3), ("u = 2^252 - 1", TOP),
    ("scalar 0: the identity", zero_word), ("scalar 1", one_word), ("scalar n - 1", minus_one_word),
    ("scalar 2", scalar_words(2)[0]), ("u = n", N), ("u = 5", 5), ("u = 5 + n", 5 + N), ("u = 2^252 - 1 - n", TOP - N),
]
boundary_t = [(f"t = {tn}, b1 = {b1}, b0 = {b0}", 4 * t + 2 * b1 + b0)
              for tn, t in (("0", 0), ("2^250 - 1", (1 << 250) - 1)) for b1 in (0, 1) for b0 in (0, 1)]
every_window = [(f"every window {w}", sum(w << (3 * j) for j in range(84))) for w in range(8)]

base = [base_case(name, u) for name, u in edge_words + boundary_t + every_window]
base += [base_case(f"random {i}", rng.randrange(1 << 252)) for i in range(20)]
mult = [mul_case(f"G, {name}", u, G) for name, u in edge_words + boundary_t]
mult += [mul_case(f"p1, {name}", u, subgroup["p1"]) for name, u in edge_words + boundary_t]
mult += [mul_case(f"random {i}", rng.randrange(1 << 252), mul(rng.randrange(1, N), G)) for i in range(20)]

adds = [
    add_case("G + G", G, G), add_case("G + 2G", G, subgroup["g2"]), add_case("G + (-G)", G, neg(G)),
    add_case("G + identity", G, (0, 1)), add_case("identity + G", (0, 1), G), add_case("identity + identity", (0, 1), (0, 1)),
    add_case("T2 + T2", torsion[4], torsion[4]), add_case("T4 + T4", torsion[2], torsion[2]),
    add_case("T8 + T8", torsion[1], torsion[1]), add_case("T8 + 7 T8", torsion[1], torsion[7]),
    add_case("G + T2", G, torsion[4]), add_case("G + T8", G, torsion[1]),
]
for i in range(20):
    p, q = random_curve_point(), random_curve_point()
    adds.append(add_case(f"random curve points {i}", p, q))
doubles = [dict(name=name, p=howl(p), out=howl(add(p, p))) for name, p in
           [("G", G), ("identity", (0, 1)), ("T2", torsion[4]), ("T4", torsion[2]), ("T8", torsion[1]), ("G + T8", add(G, torsion[1]))]
           + [(f"random curve point {i}", random_curve_point()) for i in range(10)]]

vectors = {
    "source": "edcurves.py add and mul",
    "r": hex(R), "n": hex(N), "d": hex(JUB["d"]), "mont_a": str(curve.mont_a), "mont_scale": hex(curve.scale),
    "g": howl(G),
    "torsion": [howl(t) for t in torsion],
    "subgroup": {name: howl(p) for name, p in subgroup.items()},
    "eighth": [eighth_case(name, p) for name, p in subgroup.items()],
    "off_curve": [howl(p) for p in off_curve_points()],
    "g_plus_torsion": [howl(add(G, t)) for t in torsion],
    "zero_word": hex(zero_word),
    "pairs": [[hex(a), hex(b)] for a, b in pairs],
    "add": adds, "double": doubles, "base": base, "mul": mult,
}

# Planted faults. An edit that drops a pin also shifts its hint, so the mutant computes the forged witness itself.
circom = open(CIRCOM, encoding="ascii").read()
bits = lambda u: [str((u >> i) & 1) for i in range(252)]
G8 = mul(EIGHTH, G)
fault_word = rng.randrange(1 << 252)
in_point = {"p": howl(G)}
in_pair = {"p": howl(G), "q": howl(subgroup["g2"])}
in_sub = {"p": howl(G), "eighth": howl(G8)}
in_gated = {"enable": "1", "p": howl(G), "eighth": howl(G8)}
in_base = {"u": bits(fault_word)}
mont_g = curve.to_mont(G)
mont_g2 = curve.to_mont(subgroup["g2"])
in_mont = {"m": [hex(mont_g[0]), hex(mont_g[1])]}
in_tangent = {"a": [hex(mont_g[0]), hex(mont_g[1])]}
in_chord = {"a": [hex(mont_g[0]), hex(mont_g[1])], "b": [hex(mont_g2[0]), hex(mont_g2[1])]}
in_step = {"a": [hex(mont_g2[0]), hex(mont_g2[1])], "q": [hex(mont_g[0]), hex(mont_g[1])]}


def formal_double(p):
    ex, ey = p
    sq, xx, yy = (ex + ey) ** 2 % R, ex * ex % R, ey * ey % R
    assert (yy - xx) % R and (2 - yy + xx) % R, "formal doubling met a zero denominator"
    out = ((sq - xx - yy) * pow(yy - xx, -1, R) % R, (xx + yy) * pow(2 - yy + xx, -1, R) % R)
    return dict(sq=sq, xx=xx, yy=yy, out=out)


def chain_wires(eighth, with_curve_check):
    wires = {"main.eighth[0]": eighth[1], "main.eighth[1]": eighth[0]}
    if with_curve_check:
        wires["main.oct.on.xx"] = eighth[0] * eighth[0] % R
        wires["main.oct.on.yy"] = eighth[1] * eighth[1] % R
    p = eighth
    for i in range(3):
        d = formal_double(p)
        p = d["out"]
        wires.update({f"main.oct.dbl[{i}].sq": d["sq"], f"main.oct.dbl[{i}].xx": d["xx"], f"main.oct.dbl[{i}].yy": d["yy"],
                      f"main.oct.dbl[{i}].out[0]": p[1], f"main.oct.dbl[{i}].out[1]": p[0]})
    return wires, p


off_eighth = (G8[0], (G8[1] + 1) % R)
assert not source.on_curve(JUB, off_eighth)
off_wires, off_whole = chain_wires(off_eighth, True)
assert off_whole[0] != 0
off_wires.update({"main.p[0]": off_whole[1], "main.p[1]": off_whole[0], "main.nz.inv": pow(off_whole[0], -1, R)})
identity_wires, identity_whole = chain_wires((0, 1), True)
assert identity_whole == (0, 1)
identity_wires.update({"main.p[0]": 1, "main.p[1]": 0})
assert not source.on_curve(JUB, (G[0], 3))


def unpin(hint, pin, shifted):
    return dict(find=f"    {hint}\n    {pin}\n", replace=f"    {shifted}\n")


def drop(text):
    return dict(find=f"    {text}\n", replace="")


text = lambda wires: {k: hex(v) for k, v in wires.items()}
faults = [
    dict(id="oncurve-equation", template="OnCurve", input=in_point, forged={"main.p[0]": "3", "main.yy": "9"},
         **drop("xx * (jubjubD() * yy) === yy - xx - 1;")),
    dict(id="edadd-ex-unpinned", template="EdAdd", input=in_pair, forged={},
         **unpin("out[1] <-- (1 + c) != 0 ? (a + b) / (1 + c) : 0;", "out[1] * (1 + c) === a + b;",
                 "out[1] <-- (1 + c) != 0 ? (a + b) / (1 + c) + 1 : 0;")),
    dict(id="edadd-ey-unpinned", template="EdAdd", input=in_pair, forged={},
         **unpin("out[0] <-- (1 - c) != 0 ? (cross - a - b) / (1 - c) : 0;", "out[0] * (1 - c) === cross - a - b;",
                 "out[0] <-- (1 - c) != 0 ? (cross - a - b) / (1 - c) + 1 : 0;")),
    dict(id="eddouble-ex-unpinned", template="EdDouble", input=in_point, forged={},
         **unpin("out[1] <-- (yy - xx) != 0 ? (sq - xx - yy) / (yy - xx) : 0;", "out[1] * (yy - xx) === sq - xx - yy;",
                 "out[1] <-- (yy - xx) != 0 ? (sq - xx - yy) / (yy - xx) + 1 : 0;")),
    dict(id="eddouble-ey-unpinned", template="EdDouble", input=in_point, forged={},
         **unpin("out[0] <-- (2 - yy + xx) != 0 ? (xx + yy) / (2 - yy + xx) : 0;", "out[0] * (2 - yy + xx) === xx + yy;",
                 "out[0] <-- (2 - yy + xx) != 0 ? (xx + yy) / (2 - yy + xx) + 1 : 0;")),
    dict(id="timeseight-eighth-off-curve", template="SubgroupPoint", input=in_sub, forged=text(off_wires),
         find="    component on = OnCurve();\n    on.p <== p;\n", replace=""),
    dict(id="subgroup-x-unbound", template="SubgroupPoint", input=in_sub, forged={"main.p[0]": "5"},
         **drop("p[0] === oct.out[0];")),
    dict(id="subgroup-y-unbound", template="SubgroupPoint", input=in_sub, forged={"main.p[1]": "1", "main.nz.inv": "1"},
         **drop("p[1] === oct.out[1];")),
    dict(id="subgroup-identity", template="SubgroupPoint", input=in_sub, forged=text({**identity_wires, "main.nz.inv": 0}),
         find="    component nz = NotIdentity();\n    nz.p <== p;\n", replace=""),
    dict(id="notidentity-unpinned", template="NotIdentity", input=in_point, forged={"main.p[0]": "1", "main.p[1]": "0"},
         **drop("inv * p[1] === 1;")),
    dict(id="gated-x-unbound", template="GatedSubgroupPoint", input=in_gated, forged={"main.p[0]": "5"},
         **drop("enable * (p[0] - oct.out[0]) === 0;")),
    dict(id="gated-y-unbound", template="GatedSubgroupPoint", input=in_gated, forged={"main.p[1]": "1", "main.inv": "1"},
         **drop("enable * (p[1] - oct.out[1]) === 0;")),
    dict(id="gated-identity", template="GatedSubgroupPoint", input=in_gated, forged=text(identity_wires),
         **drop("inv * p[1] === enable;")),
    dict(id="tomont-u-unpinned", template="EdToMont", input=in_point, forged={},
         **unpin("out[0] <-- (1 - ey) != 0 ? (1 + ey) / (1 - ey) : 0;", "out[0] * (1 - ey) === 1 + ey;",
                 "out[0] <-- (1 - ey) != 0 ? (1 + ey) / (1 - ey) + 1 : 0;")),
    dict(id="tomont-v-unpinned", template="EdToMont", input=in_point, forged={},
         **unpin("out[1] <-- ex != 0 ? jubjubMontScale() * out[0] / ex : 0;", "out[1] * ex === jubjubMontScale() * out[0];",
                 "out[1] <-- ex != 0 ? jubjubMontScale() * out[0] / ex + 1 : 0;")),
    dict(id="toed-ex-unpinned", template="MontToEd", input=in_mont, forged={},
         **unpin("out[1] <-- m[1] != 0 ? jubjubMontScale() * m[0] / m[1] : 0;", "out[1] * m[1] === jubjubMontScale() * m[0];",
                 "out[1] <-- m[1] != 0 ? jubjubMontScale() * m[0] / m[1] + 1 : 0;")),
    dict(id="toed-ey-unpinned", template="ScalarBaseG", input=in_base, forged={},
         **unpin("out[0] <-- (m[0] + 1) != 0 ? (m[0] - 1) / (m[0] + 1) : 0;", "out[0] * (m[0] + 1) === m[0] - 1;",
                 "out[0] <-- (m[0] + 1) != 0 ? (m[0] - 1) / (m[0] + 1) + 1 : 0;")),
    dict(id="montadd-slope-unpinned", template="ScalarBaseG", input=in_base, forged={},
         **unpin("lam <-- (b[0] - a[0]) != 0 ? (b[1] - a[1]) / (b[0] - a[0]) : 0;", "lam * (b[0] - a[0]) === b[1] - a[1];",
                 "lam <-- (b[0] - a[0]) != 0 ? (b[1] - a[1]) / (b[0] - a[0]) + 1 : 0;")),
    dict(id="montdouble-slope-unpinned", template="MontDouble", input=in_tangent, forged={},
         **unpin("lam <-- a[1] != 0 ? (3 * uu + 2 * jubjubMontA() * a[0] + 1) / (2 * a[1]) : 0;",
                 "lam * (2 * a[1]) === 3 * uu + 2 * jubjubMontA() * a[0] + 1;",
                 "lam <-- a[1] != 0 ? (3 * uu + 2 * jubjubMontA() * a[0] + 1) / (2 * a[1]) + 1 : 0;")),
    dict(id="ladder-slope1-unpinned", template="MontDoubleAdd", input=in_step, forged={},
         **unpin("l1 <-- (a[0] - q[0]) != 0 ? (a[1] - q[1]) / (a[0] - q[0]) : 0;", "l1 * (a[0] - q[0]) === a[1] - q[1];",
                 "l1 <-- (a[0] - q[0]) != 0 ? (a[1] - q[1]) / (a[0] - q[0]) + 1 : 0;")),
    dict(id="ladder-slope2-unpinned", template="MontDoubleAdd", input=in_step, forged={},
         **unpin("l2 <-- (a[0] - ur) != 0 ? 2 * a[1] / (a[0] - ur) - l1 : 0;", "(l2 + l1) * (a[0] - ur) === 2 * a[1];",
                 "l2 <-- (a[0] - ur) != 0 ? 2 * a[1] / (a[0] - ur) - l1 + 1 : 0;")),
    dict(id="window-entry-unbound", template="ScalarBaseG", input=in_base, forged={},
         find="    out[0] <== b[0] * step[0] + even[0];\n    out[1] <== b[0] * step[1] + even[1];\n",
         replace="    out[0] <-- (1 - b[0]) * step[0] + even[0];\n    out[1] <-- (1 - b[0]) * step[1] + even[1];\n"),
    dict(id="montadd-slope-unpinned-alone", template="MontAdd", forged={}, input=in_chord,
         **unpin("lam <-- (b[0] - a[0]) != 0 ? (b[1] - a[1]) / (b[0] - a[0]) : 0;", "lam * (b[0] - a[0]) === b[1] - a[1];",
                 "lam <-- (b[0] - a[0]) != 0 ? (b[1] - a[1]) / (b[0] - a[0]) + 1 : 0;")),
]
checks = circom.count("===")
for f in faults:
    f["target"] = "lib/jubjub.circom"
    if circom.count(f["find"]) != 1:
        refuse(f"fault {f['id']}: its text occurs {circom.count(f['find'])} times in jubjub.circom")
pinned = sum(find.count("===") for find in {f["find"] for f in faults})
if pinned != checks:
    refuse(f"jubjub.circom holds {checks} checks, the faults remove {pinned}")
order_keys = ["id", "target", "find", "replace", "template", "input", "forged"]
faults = [{k: f[k] for k in order_keys} for f in faults]

vectors_out = sys.argv[2] if len(sys.argv) > 2 else os.path.join(HERE, "..", "test", "vectors", "jubjub.json")
faults_out = sys.argv[3] if len(sys.argv) > 3 else os.path.join(HERE, "..", "test", "faults", "jubjub.json")
for path, doc in ((vectors_out, vectors), (faults_out, faults)):
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="ascii") as out:
        json.dump(doc, out, indent=1)
        out.write("\n")
print(f"gen_jubjub_vectors: wrote {len(base)} base, {len(mult)} mul, {len(adds)} add, {len(doubles)} double vectors and {len(faults)} faults")
