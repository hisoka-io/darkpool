# SPDX-License-Identifier: Apache-2.0
"""Writes test/vectors/tree.json from the reference model's tree fold.

Usage: python3 scripts/gen_tree_vectors.py <path to howl_model.py> <output json>
The model's lean fold skips an empty level without checking the index bit; every lean case written here keeps the
index bit 0 at each empty level, so model and circuit agree on it. Refusals are the circuit tests' own business.
"""
import importlib.util
import json
import random
import sys

if len(sys.argv) != 3:
    sys.exit("usage: gen_tree_vectors.py <howl_model.py> <out.json>")

spec = importlib.util.spec_from_file_location("howl_model", sys.argv[1])
model = importlib.util.module_from_spec(spec)
spec.loader.exec_module(model)

R = model.R
assert R == 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001, "field is BLS12-381 Fr"
assert model.H(None, 1, 2, 3) == 0x2d7646f06bef55390756551de81098ad1871b4a3362bc898c1e82bf3d3d7dbef, "H(0,[1,2,3])"
zeros = [0]
for i in range(20):
    zeros.append(model.H(None, zeros[i], zeros[i], i))
empty = zeros[20]
assert empty == 0x1855bba4cb537fe17de67c011bc7ec7e1df765bb8cd3f75c9ee3c20d672f1f7f, "EMPTY keystore root"

rng = random.Random(20261222)
word = lambda: rng.randrange(1, R)
hexw = lambda v: hex(v)


def lean(name, leaf, index, path):
    for lvl, sib in enumerate(path):
        assert sib != 0 or (index >> lvl) & 1 == 0, f"{name}: bit set at an empty level"
    assert 0 <= index < 1 << 32
    return dict(name=name, leaf=hexw(leaf), index=index, path=[hexw(p) for p in path],
                root=hexw(model.note_root(leaf, index, path)))


def level(name, cur, sib, bit, lvl=5):
    assert bit in (0, 1) and (sib != 0 or bit == 0)
    left, right = (sib, cur) if bit else (cur, sib)
    node = model.H(None, left, right, lvl)
    out = cur if sib == 0 else node
    assert out == model.fold(cur, bit << lvl, [0] * lvl + [sib], True)
    return dict(name=name, level=lvl, cur=hexw(cur), sib=hexw(sib), bit=bit, node=hexw(node), out=hexw(out))


def sparse(name, leaf, slot, path):
    assert 0 <= slot < 1 << 20
    return dict(name=name, leaf=hexw(leaf), slot=slot, path=[hexw(p) for p in path],
                root=hexw(model.ks_root(leaf, slot, path)))


full = [word() for _ in range(32)]
leaf = word()
idx = rng.randrange(0, 1 << 32)
swapped = list(full)
swapped[3], swapped[7] = swapped[7], swapped[3]
interleaved = [0, 0, word()] + [0] * 29
sparse_mid = [word() if i % 3 else 0 for i in range(32)]
mid_index = sum(1 << i for i in range(32) if sparse_mid[i] != 0 and rng.random() < 0.5)

lean_cases = [
    lean("all zero path, index 0", leaf, 0, [0] * 32),
    lean("all zero path, leaf r - 1", R - 1, 0, [0] * 32),
    lean("full path, random index", leaf, idx, full),
    lean("full path, index 0", leaf, 0, full),
    lean("full path, index 2^32 - 1", leaf, (1 << 32) - 1, full),
    lean("full path with siblings 3 and 7 swapped", leaf, idx, swapped),
    lean("leaf 4 of a 5-leaf tree: empty levels 0 and 1 below level 2", leaf, 4, interleaved),
    lean("every third level empty, bits only on filled levels", leaf, mid_index, sparse_mid),
    lean("leaf 0 and siblings r - 1", 0, idx, [R - 1] * 32),
    lean("all zero path, leaf 0", 0, 0, [0] * 32),
    lean("leaf 1 and siblings 2^128 - 1", 1, idx, [(1 << 128) - 1] * 32),
    lean("leaf 2^128 - 1 and siblings 1", (1 << 128) - 1, idx, [1] * 32),
]
assert lean_cases[2]["root"] != lean_cases[5]["root"], "swapped siblings give another root"

moved = rng.randrange(1, R)
relocated = [lean(f"one sibling at level {j}, index 2^{j}", leaf, 1 << j, [moved if i == j else 0 for i in range(32)])
             for j in range(32)]
assert len({c["root"] for c in relocated}) == 32, "a sibling at another level gives another root"
relocated_left = [lean(f"one sibling at level {j}, index 0", leaf, 0, [moved if i == j else 0 for i in range(32)])
                  for j in range(32)]
assert len({c["root"] for c in relocated + relocated_left}) == 64

ks_path = [word() for _ in range(20)]
sparse_cases = [
    sparse("slot 0, random path", word(), 0, ks_path),
    sparse("slot 777, random path", word(), 777, ks_path),
    sparse("slot 2^20 - 1, random path", word(), (1 << 20) - 1, ks_path),
    sparse("slot 777, zero siblings, zero leaf", 0, 777, [0] * 20),
    sparse("slot 777, empty tree, empty leaf", 0, 777, zeros[:20]),
    sparse("slot 0, empty tree, empty leaf", 0, 0, zeros[:20]),
]
assert sparse_cases[4]["root"] == sparse_cases[5]["root"] == hexw(empty)

a, b = word(), word()
level_cases = [
    level("left child", a, b, 0),
    level("right child", a, b, 1),
    level("empty sibling", a, 0, 0),
    level("empty sibling, node 7", 7, 0, 0),
    level("equal children", b, b, 1),
    level("r - 1 on both sides", R - 1, R - 1, 0),
]
assert level_cases[0]["out"] != level_cases[1]["out"]

json.dump(dict(source="howl_model.py fold", empty_keystore_root=hexw(empty), level=level_cases, lean=lean_cases + relocated + relocated_left,
               sparse=sparse_cases), open(sys.argv[2], "w"), indent=1)
print(f"wrote {sys.argv[2]}: {len(lean_cases + relocated + relocated_left)} lean, {len(sparse_cases)} sparse, {len(level_cases)} level")
