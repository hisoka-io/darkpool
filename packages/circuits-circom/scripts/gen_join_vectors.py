#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Write test/vectors/join.json: edge and forged join witnesses computed by an independent Python model.

usage: gen_join_vectors.py <path to howl_model.py> <path to the entry-circuit vector folder> [output path]

The model module must expose World, CIRCUITS, H, G, N, OFFSET, W252, IDENTITY, note, leaf, fold, smul, padd, eighth,
scalar_word, other_word, bits252 and small_order_point. The vector folder holds join/<owner>-<seed>.json and
faults/*.json in the shape this script writes: "inputs" (Noir parameter names), "circom" (scalar words as 252
little-endian bits, eighth points, the signature under the 252-bit challenge rule) and "public" (the 16 statement
words the circuit must return if it accepts the witness).

Every case comes from one builder. Before writing, the script asserts that this builder returns the model's own join
for honest draws of both owner kinds, that it reproduces byte for byte the stored honest vectors and the three stored
join faults (wrong amount, one note twice, another tree), and that each forged case breaks the rule it is named after
and no other rule stated here.
"""
import importlib.util
import json
import os
import sys

R = 0x73EDA753299D7D483339D80809A1D80553BDA402FFFE5BFEFFFFFFFF00000001
SEED = 20261221
B32, B128 = 1 << 32, 1 << 128
X_INDEX, Y_INDEX = 4, 5
X_VALUE, Y_VALUE = 600, 400
Y_BLIND, OUT_BLIND = 9, 5


def load(path):
    spec = importlib.util.spec_from_file_location("howl_model", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def js(x):
    if isinstance(x, bool):
        return x
    if isinstance(x, int):
        return hex(x)
    if isinstance(x, tuple):
        return dict(x=hex(x[0]), y=hex(x[1]))
    if isinstance(x, dict):
        return {k: js(v) for k, v in x.items()}
    return [js(v) for v in x]


def build(hm, w, o):
    """One join witness and the words the circuit must return for it. Two notes sit side by side at leaves 4 and 5 of
    one tree: x (owned through the keystore blind) and y (owned through blind 9). Every option bends one thing and the
    rest is recomputed honestly, signature included."""
    key_in = w.C
    statement_key = o.get("statement_key")
    other_owner = hm.H("OWNER", w.pak[0], w.pnk[0], w.ptag)
    x = hm.note(w.asset, o.get("x_value", X_VALUE), other_owner if o.get("x_stolen") else w.owner, w.psi_in, 0,
                o.get("x_key", key_in)[0], o.get("x_rule", 0))
    y = hm.note(o.get("y_asset", w.asset), o.get("y_value", Y_VALUE),
                other_owner if o.get("y_stolen") else w.owner_with(Y_BLIND), w.psi_b, 0, o.get("y_key", key_in)[0],
                o.get("y_rule", 0))
    ix, iy = o.get("x_index", X_INDEX), o.get("y_index", Y_INDEX)
    if (ix, iy) == (X_INDEX, Y_INDEX):
        px, py = [hm.leaf(y)] + w.upper, [hm.leaf(x)] + w.upper
    else:
        assert (ix, iy) == (0, B32 - 1), "only the side-by-side and the far-apart layouts are built"
        low_x, low_y = w.upper, [(s * 3 + 1) % R for s in w.upper]
        top_x, top_y = hm.fold(hm.leaf(x), ix, low_x, True), hm.fold(hm.leaf(y), iy, low_y, True)
        px, py = low_x + [top_y], low_y + [top_x]
    keystore, blind_b = w.keystore, Y_BLIND
    a, ia, pa, b, ib, pb = x, ix, px, y, iy, py
    if o.get("swap"):
        a, ia, pa, b, ib, pb = y, iy, py, x, ix, px
        keystore, blind_b = (dict(w.keystore, blind=Y_BLIND) if w.account else w.keystore), w.blind
    if o.get("same_note"):
        b, ib, pb, blind_b = a, ia, pa, w.blind
    if o.get("spoil"):
        pa = pa[:3] + [pa[3] + 1] + pa[4:]
    c_mint = o.get("c_mint", key_in)
    nf_a, nf_b = w.nullifier(w.nk, c_mint, a["psi"], ia), w.nullifier(w.nk, c_mint, b["psi"], ib)
    if "shared_b" in o:
        nf_b = hm.H("NF", o["shared_b"], b["psi"], ib)
    root = hm.fold(hm.leaf(a), ia, pa, True)
    if statement_key is not None:
        w.C = w.C_stmt = statement_key
    out = hm.note(o.get("out_asset", w.asset), o.get("amount", a["value"] + b["value"]),
                  other_owner if o.get("out_stolen") else w.owner_with(OUT_BLIND), w.psi(w.eph1),
                  o.get("parents", ia + (ib << 32)), w.C[0])
    sig_r, sig_z = w.sign(hm.H("MSG_JOIN", nf_a, nf_b, hm.leaf(out), w.bph))
    inputs = dict(bound_params_hash=w.bph, time_word=w.time_word, ks_root=w.ks_root,
                  hook_root=o.get("hook_root", 0x40B),
                  compliance_pubkey_x=w.C_stmt[0], compliance_pubkey_y=w.C_stmt[1], ak=w.AK, nk=w.nk, owner_tag=w.tag,
                  keystore=keystore, c_mint=c_mint, note_a=a, index_a=ia, path_a=pa, note_b=b, blind_b=blind_b,
                  index_b=ib, path_b=pb, sig_r=sig_r, sig_z=sig_z, note_out=out, eph_out=w.eph1, blind_out=OUT_BLIND)
    public = [*list(inputs.values())[:6], nf_a, nf_b, root, *w.minted(out, w.eph1, w.NK[0])]
    return inputs, public


def rules(hm, inputs, public):
    """The rules of the join statement this script can judge from the inputs and the published words: name -> holds."""
    a, b, out = inputs["note_a"], inputs["note_b"], inputs["note_out"]
    ia, ib, ks = inputs["index_a"], inputs["index_b"], inputs["keystore"]
    key = (inputs["compliance_pubkey_x"], inputs["compliance_pubkey_y"])
    nk_x = hm.smul(inputs["nk"], hm.G)[0]

    def owner(blind):
        if ks["is_account"]:
            return hm.H("OWNER_ACCOUNT", hm.H("HANDLE", hm.H("KS_ACCOUNT", ks["slot"], ks["acc_secret"]), blind), nk_x,
                        inputs["owner_tag"])
        return hm.H("OWNER", inputs["ak"][0], nk_x, inputs["owner_tag"])

    in_subgroup = lambda p: hm.smul(hm.N, p) == hm.IDENTITY and p != hm.IDENTITY
    return {
        "compliance key of prime order": in_subgroup(key),
        "c_mint of prime order": in_subgroup(inputs["c_mint"]),
        "note_a owned by the spender": a["owner"] == owner(ks["blind"]),
        "note_b owned by the spender": b["owner"] == owner(inputs["blind_b"]),
        "note_a without a rule": a["conditions_hash"] == 0,
        "note_b without a rule": b["conditions_hash"] == 0,
        "note_a committed to c_mint": a["c_mint_x"] == inputs["c_mint"][0],
        "note_b committed to c_mint": b["c_mint_x"] == inputs["c_mint"][0],
        "one root": hm.fold(hm.leaf(a), ia, inputs["path_a"], True) == hm.fold(hm.leaf(b), ib, inputs["path_b"], True),
        "index_a < index_b": ia < ib,
        "input assets equal": b["asset_id"] == a["asset_id"],
        "output asset equal": out["asset_id"] == a["asset_id"],
        "output owned by the spender": out["owner"] == owner(inputs["blind_out"]),
        "output parents": out["parents"] == ia + ib * B32,
        "value conserved": a["value"] + b["value"] == out["value"],
        "values below 2^128": max(a["value"], b["value"], out["value"]) < B128,
        "output committed to the compliance key": out["c_mint_x"] == key[0],
        "nullifiers from the shared secret": public[6:8] == [
            hm.H("NF", hm.smul(inputs["nk"], inputs["c_mint"])[0], n["psi"], i) for n, i in ((a, ia), (b, ib))],
    }


# name -> (owner kinds, the one rule it breaks or None for an accepted edge, options given the world)
def cases(hm):
    other_key = lambda w: w.pview
    timelock = hm.H("RULE", 1, 0, 3600, 0, 0, 0, 0, 0, 0)
    far = dict(x_index=0, y_index=B32 - 1)
    return {
        "far-apart": (("key",), None, lambda w: far),
        "max-sum": (("account",), None, lambda w: dict(x_value=B128 - 2, y_value=1)),
        "zero-values": (("key",), None, lambda w: dict(x_value=0, y_value=0)),
        "rotated-key": (("account",), None, lambda w: dict(c_mint=other_key(w), x_key=other_key(w), y_key=other_key(w))),
        "overflow": (("key",), "values below 2^128", lambda w: dict(x_value=B128 - 1, y_value=1)),
        "statement-key": (("key",), "compliance key of prime order",
                          lambda w: dict(statement_key=hm.padd(w.C, hm.small_order_point(w.rng)))),
        "other-tree": (("account",), "one root", lambda w: dict(spoil=True)),
        "same-note": (("account",), "index_a < index_b", lambda w: dict(same_note=True)),
        "wrong-order": (("key", "account"), "index_a < index_b", lambda w: dict(swap=True)),
        "assets-differ": (("key",), "input assets equal", lambda w: dict(y_asset=w.want)),
        "out-asset": (("account",), "output asset equal", lambda w: dict(out_asset=w.want)),
        "out-owner": (("account",), "output owned by the spender", lambda w: dict(out_stolen=True)),
        "out-parents": (("key",), "output parents", lambda w: dict(parents=Y_INDEX + (X_INDEX << 32))),
        "amount": (("account",), "value conserved", lambda w: dict(amount=X_VALUE + Y_VALUE + 1)),
        "c-mint-a": (("account",), "note_a committed to c_mint", lambda w: dict(c_mint=other_key(w), y_key=other_key(w))),
        "c-mint-b": (("key",), "note_b committed to c_mint", lambda w: dict(c_mint=other_key(w), x_key=other_key(w))),
        "owner-a": (("key",), "note_a owned by the spender", lambda w: dict(x_stolen=True)),
        "owner-b": (("account",), "note_b owned by the spender", lambda w: dict(y_stolen=True)),
        "rule-a": (("account",), "note_a without a rule", lambda w: dict(x_rule=timelock)),
        "rule-b": (("key",), "note_b without a rule", lambda w: dict(y_rule=timelock)),
        "detached-nullifier-b": (("key",), "nullifiers from the shared secret", lambda w: dict(shared_b=7, hook_root=7)),
    }


def main():
    if len(sys.argv) not in (3, 4):
        sys.exit(__doc__)
    hm = load(sys.argv[1])
    vec_dir = sys.argv[2]
    here = os.path.dirname(os.path.abspath(__file__))
    out_path = sys.argv[3] if len(sys.argv) == 4 else os.path.join(here, "..", "test", "vectors", "join.json")
    assert hm.R == R and hm.OFFSET == (1 << 251) + 1 and hm.W252 == 1 << 252
    assert hm.sponge(0, [1, 2, 3]) == 0x2D7646F06BEF55390756551DE81098AD1871B4A3362BC898C1E82BF3D3D7DBEF, "sponge known answer"
    assert hm.smul(hm.N, hm.G) == hm.IDENTITY and hm.smul(1, hm.G) == hm.G, "generator order"

    def world(kind, rule, seed=SEED, prepare=None):
        w = hm.World(seed=seed, account=kind == "account", policy="subgroup", rule=rule)
        if prepare:
            prepare(w)
        return w

    def circom_part(noir, circ):
        out = {}
        for k in ("nk", "eph_out"):
            assert hm.smul(hm.OFFSET + hm.scalar_word(noir[k]), hm.G) == hm.smul(noir[k], hm.G)
            out[k + "_bits"] = hm.bits252(hm.scalar_word(noir[k]))
        key = (noir["compliance_pubkey_x"], noir["compliance_pubkey_y"])
        for k, p in (("compliance_pk", key), ("c_mint", noir["c_mint"]), ("ak", noir["ak"])):
            out[k + "_eighth"] = js(hm.eighth(p))
        z = circ["sig_z"]
        out.update(sig_r=js(circ["sig_r"]), sig_z=hex(z), sig_z_bits=hm.bits252(hm.scalar_word(z)))
        return out

    def record(kind, options, seed=SEED, prepare=None, **extra):
        runs = []
        for rule in ("noir", "circom"):
            w = world(kind, rule, seed, prepare)
            runs.append(build(hm, w, options(w)))
        (noir, public), (circ, public_circom) = runs
        assert public == public_circom, "the challenge rule changed a public word"
        assert len(public) == 16
        doc = dict(circuit="join", owner=kind, seed=seed, policy="subgroup", **extra, inputs=js(noir),
                   circom=circom_part(noir, circ), public=[hex(v) for v in public])
        return doc, noir, circ

    stored = lambda *rel: json.load(open(os.path.join(vec_dir, *rel)))
    same = lambda doc, ref: all(doc[k] == ref[k] for k in ("inputs", "circom", "public"))

    for kind in ("key", "account"):
        for seed in (SEED, SEED + 1):
            for rule in ("noir", "circom"):
                assert build(hm, world(kind, rule, seed), {}) == hm.CIRCUITS["join"](world(kind, rule, seed))[:2], \
                    f"builder differs from the model's join ({kind}, {seed}, {rule})"
            doc, noir, _ = record(kind, lambda w: {}, seed)
            assert same(doc, stored("join", f"{kind}-{seed}.json")), f"honest {kind} vector {seed} not reproduced"
            assert all(rules(hm, noir, [int(v, 16) for v in doc["public"]]).values()), "an honest witness breaks a rule"
    known = {"one more than the note holds": dict(amount=X_VALUE + Y_VALUE + 1),
             "one note used as both inputs": dict(same_note=True),
             "first input from another tree": dict(spoil=True)}
    fault_dir = os.path.join(vec_dir, "faults")
    seen = set()
    for name in sorted(os.listdir(fault_dir)):
        ref = stored("faults", name)
        if ref["circuit"] == "join" and ref["fault"] in known:
            doc, _, _ = record("key", lambda w, o=known[ref["fault"]]: o, ref["seed"])
            assert same(doc, ref), f"stored fault {name} not reproduced"
            seen.add(ref["fault"])
    assert seen == set(known), f"stored join faults missing: {sorted(set(known) - seen)}"

    out = {}
    for name, (kinds, broken, options) in cases(hm).items():
        for kind in kinds:
            prepare = None
            if name == "statement-key":
                # an ephemeral scalar at or above 2^251 + 1 is its own circuit multiplier, also on a point outside the subgroup
                prepare = lambda w: setattr(w, "eph1", hm.OFFSET + w.eph1 % (hm.N - hm.OFFSET))
            doc, noir, _ = record(kind, options, prepare=prepare, case=name,
                                  expect="accepted" if broken is None else "refused", breaks=broken)
            held = rules(hm, noir, [int(v, 16) for v in doc["public"]])
            assert [k for k, ok in held.items() if not ok] == ([] if broken is None else [broken]), (name, kind, held)
            if name == "statement-key":
                assert hm.scalar_word(noir["eph_out"]) + hm.OFFSET == noir["eph_out"]
            out[f"{name}:{kind}"] = doc

    def small_words(w):
        w.nk = (hm.OFFSET + 0x1234) % hm.N
        w.NK = hm.smul(w.nk, hm.G)
        w.owner = w.owner_with(w.blind)
        w.eph1 = (hm.OFFSET + 0x5678) % hm.N

    aliased = None
    for seed in range(SEED, SEED + 400):
        doc, noir, circ = record("key", lambda w: {}, seed, small_words, case="aliased", expect="accepted", breaks=None)
        if hm.other_word(circ["sig_z"]) is not None:
            alt = {k + "_bits": hm.bits252(hm.other_word(noir[k])) for k in ("nk", "eph_out")}
            alt["sig_z_bits"] = hm.bits252(hm.other_word(circ["sig_z"]))
            assert all(alt[k] != doc["circom"][k] for k in alt)
            aliased = dict(doc, circom_alt=alt)
            break
    assert aliased is not None, "no seed with a signature word that has a second form"

    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    with open(out_path, "w") as f:
        json.dump(dict(circuit="join", source="scripts/gen_join_vectors.py over the model's primitives",
                       cases=out, aliased=aliased), f, separators=(",", ":"))
        f.write("\n")
    print(f"{len(out)} cases and the aliased vector in {out_path}")


if __name__ == "__main__":
    main()
