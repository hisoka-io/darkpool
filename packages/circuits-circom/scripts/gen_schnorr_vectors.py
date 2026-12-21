#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Write test/vectors/schnorr.json: Schnorr signatures computed by an independent Python model.

usage: gen_schnorr_vectors.py <path to howl_model.py> <path to the entry-circuit vector folder> [output path]

The model module must expose World, CIRCUITS, H, sponge, TAGS, R, N, G, CV, IDENTITY, OFFSET, W252, smul, padd, bits252,
scalar_word, other_word, challenge_scalar and small_order_point. The vector folder holds <circuit>/<owner>-<seed>.json
files whose "circom" part carries sig_r, sig_z and sig_z_bits. Before writing, the script asserts the sponge known answer
of the statement spec, that every signature it emits satisfies [z]G = R + [e]AK under its challenge rule, and that every
signature it re-derives from a seed equals the one stored in the vector folder.
"""
import importlib.util
import json
import os
import random
import sys

R = 0x73EDA753299D7D483339D80809A1D80553BDA402FFFE5BFEFFFFFFFF00000001
SOURCES = [
    ("withdraw", False, 20261221), ("withdraw", False, 20261222), ("withdraw", True, 20261221),
    ("transfer", False, 20261221), ("join", False, 20261221), ("split", True, 20261222),
    ("keystore_rotate", False, 20261221), ("keystore_rotate", False, 20261223),
]
EDGE_SEED = 0x5C4E


def load(path):
    spec = importlib.util.spec_from_file_location("howl_model", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def main():
    if len(sys.argv) not in (3, 4):
        sys.exit(__doc__)
    hm = load(sys.argv[1])
    vec_dir = sys.argv[2]
    here = os.path.dirname(os.path.abspath(__file__))
    out_path = sys.argv[3] if len(sys.argv) == 4 else os.path.join(here, "..", "test", "vectors", "schnorr.json")
    n, g = hm.N, hm.G
    offset, w252 = (1 << 251) + 1, 1 << 252
    domain = hm.TAGS["SCHNORR_DOMAIN"]
    assert hm.R == R and hm.OFFSET == offset and hm.W252 == w252
    assert hm.sponge(0, [1, 2, 3]) == 0x2D7646F06BEF55390756551DE81098AD1871B4A3362BC898C1E82BF3D3D7DBEF, "sponge known answer"
    assert hm.smul(n, g) == hm.IDENTITY and hm.smul(1, g) == g, "generator order"

    h = lambda v: hex(v)
    pt = lambda p: [h(p[0]), h(p[1])]
    challenge = lambda r, ak, m: hm.H(None, domain, *r, *ak, m)

    def holds(ak, r, z, e):
        return hm.smul(z % n, g) == hm.padd(r, hm.smul(e % n, ak))

    def record(sk, k, m, ak, r, z, **extra):
        c = challenge(r, ak, m)
        e = hm.challenge_scalar(c)
        assert e == (offset + c % w252) % n
        assert hm.smul(sk, g) == ak and hm.smul(k, g) == r and z == (k + e * sk) % n
        assert holds(ak, r, z, e), "signature equation under the low-252-bit challenge rule"
        u = hm.scalar_word(z)
        assert u < w252 and (offset + u) % n == z
        return dict(extra, sk=h(sk), k=h(k), m=h(m), ak=pt(ak), sig_r=pt(r), c=h(c), e=h(e), sig_z=h(z), sig_z_word=h(u))

    signer = hm.World(seed=EDGE_SEED, policy="subgroup", rule="circom")

    def model_sign(sk, k, m):
        signer.ask, signer.AK, signer.k, signer.RR = sk, hm.smul(sk, g), k, hm.smul(k, g)
        r, z = signer.sign(m)
        return signer.AK, r, z

    def rerun(circuit, account, seed, rule):
        """The one signature the model makes for this entry circuit: (world, message, R, z)."""
        w = hm.World(seed=seed, account=account, policy="subgroup", rule=rule)
        calls, plain = [], w.sign

        def sign(m, sk=None, pk=None):
            r, z = plain(m, sk, pk)
            calls.append((m, r, z))
            return r, z

        w.sign = sign
        hm.CIRCUITS[circuit](w)
        assert len(calls) == 1, f"{circuit}: expected one signature, the model made {len(calls)}"
        return (w, *calls[0])

    from_vectors, port = [], []
    for circuit, account, seed in SOURCES:
        name = f"{circuit}/{'account' if account else 'key'}-{seed}.json"
        with open(os.path.join(vec_dir, name)) as f:
            stored = json.load(f)
        w, m, r, z = rerun(circuit, account, seed, "circom")
        cp = stored["circom"]
        assert cp["sig_r"] == dict(x=h(r[0]), y=h(r[1])) and cp["sig_z"] == h(z), f"{name}: stored signature differs"
        assert cp["sig_z_bits"] == hm.bits252(hm.scalar_word(z)), f"{name}: stored signature bits differ"
        from_vectors.append(record(w.ask, w.k, m, w.AK, r, z, source=name))
        w, m_n, r_n, z_n = rerun(circuit, account, seed, "noir")
        assert m_n == m and stored["inputs"]["sig_r"] == dict(x=h(r_n[0]), y=h(r_n[1])) and stored["inputs"]["sig_z"] == h(z_n)
        c_n = challenge(r_n, w.AK, m)
        assert holds(w.AK, r_n, z_n, c_n), "signature equation under the full-challenge rule"
        assert not holds(w.AK, r_n, z_n, hm.challenge_scalar(c_n)), f"{name}: both rules accept one signature"
        port.append(dict(source=name, m=h(m), ak=pt(w.AK), sig_r=pt(r_n), sig_z=h(z_n), sig_z_word=h(hm.scalar_word(z_n))))

    rng = random.Random(EDGE_SEED)
    draw = lambda: rng.randrange(1, n)
    edge = []
    for sk, k, m in ((1, 1, 0), (n - 1, n - 1, R - 1), (draw(), draw(), 1), (draw(), draw(), (1 << 128) - 1),
                     (draw(), 1, rng.randrange(R)), (1, draw(), rng.randrange(R))):
        ak, r, z = model_sign(sk, k, m)
        edge.append(record(sk, k, m, ak, r, z))

    sk, k = draw(), draw()
    ak, r = hm.smul(sk, g), hm.smul(k, g)
    alias_m = next(m for m in range(1 << 16) if challenge(r, ak, m) < (1 << 255) - R)
    _, _, z = model_sign(sk, k, alias_m)
    c = challenge(r, ak, alias_m)
    e_alias = (offset + (c + R) % w252) % n
    z_alias = (k + e_alias * sk) % n
    assert c + R < (1 << 255) and e_alias != hm.challenge_scalar(c) and holds(ak, r, z_alias, e_alias)
    alias = record(sk, k, alias_m, ak, r, z, alias_e=h(e_alias), alias_sig_z=h(z_alias),
                   alias_sig_z_word=h(hm.scalar_word(z_alias)))

    two_m = next(m for m in range(1 << 16)
                 if hm.other_word((k + hm.challenge_scalar(challenge(r, ak, m)) * sk) % n) is not None)
    _, _, z = model_sign(sk, k, two_m)
    other = hm.other_word(z)
    assert other == hm.scalar_word(z) + n and other < w252 and (offset + other) % n == z
    two_words = record(sk, k, two_m, ak, r, z, sig_z_word_other=h(other))

    t8 = hm.small_order_point(rng)
    t4, t2 = hm.smul(2, t8), hm.smul(4, t8)
    assert hm.smul(2, t2) == hm.IDENTITY != t2 and hm.smul(2, t4) == t2 and hm.smul(2, t8) == t4
    zero_word = hm.scalar_word(0)
    assert (offset + zero_word) % n == 0 and hm.other_word(0) is None

    doc = {
        "curve": {"r": h(R), "n": h(n), "d": h(hm.CV["d"]), "g": pt(g), "offset": h(offset)},
        "domain": h(domain),
        "from_vectors": from_vectors,
        "port_rule": port,
        "edge": edge,
        "alias": alias,
        "two_words": two_words,
        "torsion": {"order2": pt(t2), "order4": pt(t4), "order8": pt(t8)},
        "zero_word": h(zero_word),
    }
    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    with open(out_path, "w") as f:
        json.dump(doc, f, indent=2)
        f.write("\n")
    print(f"gen_schnorr_vectors: known answers ok, wrote {os.path.normpath(out_path)}")


if __name__ == "__main__":
    main()
