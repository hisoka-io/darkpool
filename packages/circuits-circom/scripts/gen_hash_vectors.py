#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Write test/vectors/hash.json: Poseidon2, sponge, keystream and cipher vectors computed by an independent Python model.

usage: gen_hash_vectors.py <path to howl_model.py> [output path]

The model module must expose permute, sponge, encrypt and TAGS. Before writing, the script asserts the permutation known
answer and the sponge and keystream known answers listed in the statement spec, section 2.
"""
import importlib.util
import json
import os
import random
import re
import sys

R = 0x73EDA753299D7D483339D80809A1D80553BDA402FFFE5BFEFFFFFFFF00000001
BN254_R = 0x30644E72E131A029B85045B68181585D2833E84879B9709143E1F593F0000001
# (circom function, name in the model's tag table or None, keccak256 label)
TAG_LABELS = [
    ("tagCore", "CORE", "hisoka.howl.core"),
    ("tagLeaf", "LEAF", "hisoka.howl.leaf"),
    ("tagOwner", "OWNER", "hisoka.howl.owner"),
    ("tagHandle", "HANDLE", "hisoka.howl.owner.handle"),
    ("tagOwnerAccount", "OWNER_ACCOUNT", "hisoka.howl.owner.account"),
    ("tagNf", "NF", "hisoka.howl.nf"),
    ("tagPsi", "PSI", "hisoka.howl.psi"),
    ("tagEnc", "ENC", "hisoka.howl.enc"),
    ("tagEncCore", "ENC_CORE", "hisoka.howl.enc.core"),
    ("tagWrap", "WRAP", "hisoka.howl.wrap"),
    ("tagRule", "RULE", "hisoka.howl.rule"),
    ("tagMsgWithdraw", "MSG_WITHDRAW", "hisoka.howl.msg.withdraw"),
    ("tagMsgTransfer", "MSG_TRANSFER", "hisoka.howl.msg.transfer"),
    ("tagMsgJoin", "MSG_JOIN", "hisoka.howl.msg.join"),
    ("tagMsgSplit", "MSG_SPLIT", "hisoka.howl.msg.split"),
    ("tagKsAccount", "KS_ACCOUNT", "hisoka.keystore.account"),
    ("tagKsKey", "KS_KEY", "hisoka.keystore.key"),
    ("tagKsRecovery", "KS_RECOVERY", "hisoka.keystore.recovery"),
    ("tagKsLeaf", "KS_LEAF", "hisoka.keystore.leaf"),
    ("tagMsgKeystore", "MSG_KEYSTORE", "hisoka.keystore.msg"),
    ("tagSwapLeg", None, "hisoka.howl.swap.leg"),
    ("tagMsgSwapSide", None, "hisoka.howl.msg.swap.side"),
]
EDGE = [0, 1, R - 1, (1 << 128) - 1]
HASH_TAG_NAMES = ["WRAP", "PSI", "HANDLE", "OWNER", "MSG_JOIN", "MSG_WITHDRAW", "KS_LEAF", "CORE", "MSG_SPLIT", "RULE"]


def keccak256(data):
    """Keccak-256 with the original 0x01 padding (FIPS 202 section 3 permutation)."""
    mask = (1 << 64) - 1
    rol = lambda v, k: ((v << (k % 64)) | (v >> (64 - k % 64))) & mask if k % 64 else v
    rc, lfsr = [], 1
    for _ in range(24):
        word = 0
        for j in range(7):
            if lfsr & 1:
                word |= 1 << ((1 << j) - 1)
            lfsr = (lfsr << 1) ^ (0x171 if lfsr & 0x80 else 0)
        rc.append(word)

    def f(a):
        for rnd in range(24):
            c = [a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4] for x in range(5)]
            d = [c[(x - 1) % 5] ^ rol(c[(x + 1) % 5], 1) for x in range(5)]
            a = [[a[x][y] ^ d[x] for y in range(5)] for x in range(5)]
            b = [[0] * 5 for _ in range(5)]
            x, y, cur = 1, 0, a[1][0]
            b[0][0] = a[0][0]
            for t in range(24):
                nx, ny = y, (2 * x + 3 * y) % 5
                b[nx][ny] = rol(cur, (t + 1) * (t + 2) // 2)
                x, y, cur = nx, ny, a[nx][ny]
            a = [[b[x][y] ^ (~b[(x + 1) % 5][y] & mask & b[(x + 2) % 5][y]) for y in range(5)] for x in range(5)]
            a[0][0] ^= rc[rnd]
        return a

    rate = 136
    padded = data + b"\x01" + b"\x00" * (-(len(data) + 1) % rate)
    padded = padded[:-1] + bytes([padded[-1] | 0x80])
    a = [[0] * 5 for _ in range(5)]
    for off in range(0, len(padded), rate):
        for i in range(rate // 8):
            a[i % 5][i // 5] ^= int.from_bytes(padded[off + 8 * i:off + 8 * i + 8], "little")
        a = f(a)
    return b"".join(a[i % 5][i // 5].to_bytes(8, "little") for i in range(4))


def load(path):
    spec = importlib.util.spec_from_file_location("howl_model", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def check_known_answers(m):
    assert m.permute([0, 1, 2, 3]) == [
        0x28FF6C4EDF9768C08AE26290487E93449CC8BC155FC2FAD92A344ADCEB3ADA6D,
        0x0E56F2B6FAD25075AA93560185B70E2B180ED7E269159C507C288B6747A0DB2D,
        0x6D8196F28DA6006BB89B3DF94600ACDC03D0BA7C2B0F3F4409A54C1DB6BF30D0,
        0x07CFB49540EE456CCE38B8A7D1A930A57FFC6660737F6589EF184C5E15334E36,
    ], "permutation known answer"
    t = m.TAGS
    assert m.sponge(0, [1, 2, 3]) == 0x2D7646F06BEF55390756551DE81098AD1871B4A3362BC898C1E82BF3D3D7DBEF
    assert m.sponge(t["OWNER"], [1, 2, 3]) == 0x3BE55BC8F3E3C8498AC5BCCC3600B7303C9DDCDF8A13991960FF6B7D9E194A8A
    assert m.sponge(t["PSI"], [7]) == 0x5E969D26914A3AEFA4B31427F9A26AFDA0CC8BD7F469F35BA080E41F6B349AFF
    assert m.sponge(t["CORE"], list(range(1, 8))) == 0x0061CCA4F9523CA4E8756E6FE03EA5ADD5CE1B9AD0780EA5A6E8F2DAE978F863
    assert m.sponge(0, []) == 0x447E7F6236DFAF8F3DDF7F0CD38EAE309B9BFF95F4EA6ECF2A46D106ABD0623C
    ks = m.encrypt("ENC", 0x1234, 0x5678, [0] * 7)
    assert [ks[0], ks[3], ks[6]] == [
        0x227E2DBAA88023402A54C72CBA701623A724E373D9E10DECB6675E40FCFDBC9C,
        0x056FFE21DBE70AA1BC3BF1596AD8551EE21D872883B6ECF79A82EFDE880253C2,
        0x4C67C82C5FF471FA598D8DE7B2F1BE29A82B80041CFD7631203460AF5D395CFE,
    ], "keystream known answer"


def tag_table(m):
    assert keccak256(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470", "keccak256 known answer"
    table = []
    for fn, name, label in TAG_LABELS:
        value = int.from_bytes(keccak256(label.encode())[:8], "big")
        assert name is None or m.TAGS[name] == value, f"tag {name} is not keccak256({label!r})[:8]"
        table.append({"fn": fn, "label": label, "value": hex(value)})
    domain = int.from_bytes(keccak256(b"hisoka.frost.grumpkin"), "big") % BN254_R
    assert m.TAGS["SCHNORR_DOMAIN"] == domain, "SCHNORR_DOMAIN is not keccak256 of its label mod BN254 Fr"
    table.append({"fn": "schnorrDomain", "label": "hisoka.frost.grumpkin", "value": hex(domain)})
    return table


def hash_sites(m):
    """(name, tag, input count) of every hash call site in tags.nr, streams with count 0, plus the two swap tags."""
    src = open(os.path.join(m.LAB, "circuits", "howl", "shared", "src", "tags.nr")).read()
    block = re.search(r"global SITES: \[\(Field, Field\); (\d+)\] = \[(.*?)\n\];", src, re.S)
    rows = re.findall(r"\((\w+), (\d+)\)", block.group(2))
    assert len(rows) == int(block.group(1)), "SITES row count"
    sites = [(name, 0 if name == "0" else m.TAGS[name], int(n)) for name, n in rows]
    label = {fn: text for fn, _, text in TAG_LABELS}
    for fn, n in (("tagSwapLeg", 3), ("tagMsgSwapSide", 9)):
        sites.append((fn, int.from_bytes(keccak256(label[fn].encode())[:8], "big"), n))
    return [{"name": name, "tag": hex(tag), "n": n} for name, tag, n in sites]


def words(rng, n, salt):
    out = []
    for i in range(n):
        k = (i + salt) % (len(EDGE) + 2)
        out.append(EDGE[k] if k < len(EDGE) else rng.randrange(R))
    return out


def keystream(m, tag, cek, seed, n):
    return m.encrypt(tag, cek, seed, [0] * n)


def main():
    if len(sys.argv) not in (2, 3):
        sys.exit(__doc__)
    m = load(sys.argv[1])
    here = os.path.dirname(os.path.abspath(__file__))
    out_path = sys.argv[2] if len(sys.argv) == 3 else os.path.join(here, "..", "test", "vectors", "hash.json")
    check_known_answers(m)
    t = m.TAGS
    rng = random.Random(0x5EED)
    h = lambda v: hex(v)

    perm = [[0, 1, 2, 3], [0, 0, 0, 0], [R - 1] * 4, [(1 << 128) - 1] * 4, [rng.randrange(R) for _ in range(4)]]
    perm_vec = [{"in": [h(x) for x in s], "out": [h(x) for x in m.permute(list(s))]} for s in perm]

    hash_vec = []
    for n in range(10):
        for tag_name in (None, HASH_TAG_NAMES[n]):
            tag = 0 if tag_name is None else t[tag_name]
            for salt in (0, 3):
                xs = words(rng, n, salt)
                hash_vec.append({"n": n, "tag": h(tag), "tag_name": tag_name or "0", "in": [h(x) for x in xs],
                                 "out": h(m.sponge(tag, xs))})
    table = tag_table(m)
    sites = hash_sites(m)
    for site in sites[-2:]:
        tag, n = int(site["tag"], 16), site["n"]
        xs = words(rng, n, 1)
        hash_vec.append({"n": n, "tag": h(tag), "tag_name": site["name"], "in": [h(x) for x in xs], "out": h(m.sponge(tag, xs))})

    h3_vec = []
    for pick in (0, 1):
        for salt in (0, 2):
            a, b = words(rng, 3, salt), words(rng, 3, salt + 1)
            exp = m.sponge(t["OWNER_ACCOUNT"], b) if pick else m.sponge(t["OWNER"], a)
            h3_vec.append({"tag_a": "OWNER", "tag_b": "OWNER_ACCOUNT", "pick": pick, "a": [h(x) for x in a],
                           "b": [h(x) for x in b], "out": h(exp)})

    ks_vec, enc_vec = [], []
    for n in (5, 7):
        for tag_name in ("ENC", "ENC_CORE"):
            for cek, seed in ((0x1234, 0x5678), (0, R - 1), (rng.randrange(R), rng.randrange(R))):
                ks_vec.append({"n": n, "tag": tag_name, "cek": h(cek), "seed": h(seed),
                               "out": [h(x) for x in keystream(m, tag_name, cek, seed, n)]})
                pt = words(rng, n, n + seed % 5)
                enc_vec.append({"n": n, "tag": tag_name, "cek": h(cek), "seed": h(seed), "pt": [h(x) for x in pt],
                                "ct": [h(x) for x in m.encrypt(tag_name, cek, seed, pt)]})

    doc = {"tags": table, "sites": sites, "perm": perm_vec, "hash": hash_vec, "hash3or3": h3_vec,
           "keystream": ks_vec, "encrypt": enc_vec}
    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    with open(out_path, "w") as f:
        json.dump(doc, f, indent=1)
        f.write("\n")
    print(f"gen_hash_vectors: known answers ok, wrote {os.path.normpath(out_path)}")


if __name__ == "__main__":
    main()
