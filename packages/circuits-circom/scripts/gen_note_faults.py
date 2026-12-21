# SPDX-License-Identifier: Apache-2.0
"""Writes test/faults/note_trace.json: the planted faults of note.circom whose forged witness changes a hash input, so
the forgery must carry the whole permutation. The trace is the witness of Hash3Or3 alone, which has no such check.

Usage: python3 scripts/gen_note_faults.py <circom binary> <test/vectors/note.json> <output json>
"""
import json
import os
import subprocess
import sys
import tempfile

if len(sys.argv) != 4:
    sys.exit("usage: gen_note_faults.py <circom> <note vectors json> <out.json>")
CIRCOM, VECTORS, OUT = sys.argv[1:]
PKG = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CIRCUITS = os.path.join(PKG, "circuits")
R = 0x73EDA753299D7D483339D80809A1D80553BDA402FFFE5BFEFFFFFFFF00000001
MAIN = """pragma circom 2.2.3;
include "lib/sponge.circom";
include "lib/tags.circom";
component main = Hash3Or3(tagOwner(), tagOwnerAccount());
"""


def read_wtns(path):
    raw = open(path, "rb").read()
    u32 = lambda at: int.from_bytes(raw[at:at + 4], "little")
    assert raw[:4] == b"wtns" and u32(8) == 2
    at, n8, values = 12, 0, []
    for _ in range(2):
        kind, size = u32(at), int.from_bytes(raw[at + 4:at + 12], "little")
        body = at + 12
        if kind == 1:
            n8 = u32(body)
            assert int.from_bytes(raw[body + 4:body + 4 + n8], "little") == R
        elif kind == 2:
            values = [int.from_bytes(raw[body + i:body + i + n8], "little") for i in range(0, size, n8)]
        at = body + size
    assert n8 == 32 and values and values[0] == 1
    return values


def trace(work, inputs):
    """name -> value for every wire of Hash3Or3 on the given inputs."""
    main = os.path.join(work, "trace.circom")
    open(main, "w").write(MAIN)
    subprocess.run([CIRCOM, main, "--prime", "bls12381", "--O1", "--wasm", "--sym", "-l", CIRCUITS, "-o", work],
                   check=True, stdout=subprocess.DEVNULL)
    open(os.path.join(work, "trace_js", "package.json"), "w").write('{"type":"commonjs"}\n')
    json.dump({k: [str(x) for x in v] if isinstance(v, list) else str(v) for k, v in inputs.items()},
              open(os.path.join(work, "in.json"), "w"))
    subprocess.run(["node", os.path.join(work, "trace_js", "generate_witness.js"),
                    os.path.join(work, "trace_js", "trace.wasm"), os.path.join(work, "in.json"),
                    os.path.join(work, "out.wtns")], check=True, stdout=subprocess.DEVNULL)
    values = read_wtns(os.path.join(work, "out.wtns"))
    out = {}
    for line in open(os.path.join(work, "trace.sym")):
        _, wire, _, name = line.rstrip("\n").split(",", 3)
        if int(wire) > 0:
            out[name] = values[int(wire)]
    return out


v = json.load(open(VECTORS))
key = v["key_owner"]
word = lambda h: int(h, 16)
ak = [word(x) for x in key["ak"]]
nk_x, tag, handle = word(key["nk_x"]), word(key["owner_tag"]), word(key["handle"])

with tempfile.TemporaryDirectory() as work:
    known = v["account_owner"]
    kh = dict(pick=1, a=[0, 0, 0], b=[word(known["handle"]), word(known["nk_x"]), word(known["owner_tag"])])
    assert trace(work, kh)["main.out"] == word(known["owner"]), "Hash3Or3 differs from the model's account owner"
    zero_tag = trace(work, dict(pick=0, a=[ak[0], nk_x, 0], b=[handle, nk_x, 0]))
    bad = {p["label"]: [word(x) for x in p["ak"]] for p in v["bad_points"]}
    bad_keys = [(slug, bad[label], trace(work, dict(pick=0, a=[bad[label][0], nk_x, tag], b=[handle, nk_x, tag])))
                for slug, label in (("order-8", "order 8"), ("cofactor-part", "G plus an order-2 point"))]
    kind_two = trace(work, dict(pick=2, a=[ak[0], nk_x, tag], b=[handle, nk_x, tag]))


def carried(tr, prefix, extra):
    out = {name.replace("main.", prefix, 1): str(x) for name, x in tr.items() if name != "main.out"}
    out.update({name: str(x % R) for name, x in extra.items()})
    return out


hash_input = dict(is_account="0", ak_x=key["ak"][0], handle=key["handle"], nk_x=key["nk_x"], owner_tag=key["owner_tag"])
full_input = {k: key[k] for k in ("is_account", "ak", "ak_eighth", "handle", "nk_x", "owner_tag")}
faults = [
    dict(id="owner-tag-may-be-zero", target="lib/note.circom",
         find="    component tag_nonzero = NonZero();\n    tag_nonzero.in <== owner_tag;\n", replace="",
         template="AddressOwnerHash", input=hash_input,
         forged=carried(zero_tag, "main.h.", {"main.owner_tag": 0, "main.owner": zero_tag["main.out"]})),
    dict(id="owner-kind-not-boolean", target="lib/note.circom", find="    Bool()(is_account);\n", replace="",
         template="AddressOwner", input=full_input,
         forged=carried(kind_two, "main.h.h.", {
             "main.is_account": 2, "main.key.enable": -1, "main.key.inv": -pow(ak[1], R - 2, R),
             "main.owner": kind_two["main.out"]})),
]
KEY_CHECK = """    component key = GatedSubgroupPoint();
    key.enable <== 1 - is_account;
    key.p[0] <== ak[0];
    key.p[1] <== ak[1];
    key.eighth[0] <== ak_eighth[0];
    key.eighth[1] <== ak_eighth[1];
"""
for slug, p, tr in bad_keys:
    faults.append(dict(id=f"owner-key-{slug}", target="lib/note.circom", find=KEY_CHECK, replace="",
                       template="AddressOwner", input=full_input,
                       forged=carried(tr, "main.h.h.", {"main.ak[0]": p[0], "main.ak[1]": p[1],
                                                        "main.owner": tr["main.out"]})))
with open(OUT, "w") as f:
    json.dump(faults, f, indent=1)
    f.write("\n")
