# SPDX-License-Identifier: Apache-2.0
"""Honest random inputs of one circuit and the statement words the second opinion's Noir circuit gives for them, one
JSON line per seed: {seed, owner, prefix, inputs, circom, words} or {seed, owner, error}. inputs and circom have the
shape of the second opinion's vectors, prefix names the public parameters of the Noir main, words are their values
followed by the words it returns. Exits 3 when the second opinion has no such circuit.

Usage: python3 -B scripts/differential_vectors.py <howl-bls-migration-plan> <scratch folder> <circuit> <count>

An even seed has an account owner, an odd one a key owner. On top of the model's draws a seed varies the asset, the
amounts up to 128 bits, the leaf index, empty siblings, the times, the keystore slot and leaf, the lock, the payee kind,
the recovery key and the rotate op. HOWL_JOBS inputs run side by side (6 unless set). Writes only to the scratch folder.
"""
import importlib.util
import json
import os
import random
import re
import shutil
import sys
from concurrent.futures import ProcessPoolExecutor

if len(sys.argv) != 5:
    sys.exit("usage: differential_vectors.py <howl-bls-migration-plan> <scratch folder> <circuit> <count>")
SECOND, SCRATCH, CIRCUIT, COUNT = os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2]), sys.argv[3], int(sys.argv[4])
sys.path.insert(0, os.path.join(SECOND, "scripts"))
import circom_vectors as cv  # noqa: E402
import honest  # noqa: E402
import howl_model as hm  # noqa: E402

NBLS = os.path.join(SECOND, "ext", "bin", "nbls")
NOIR = os.path.join(SCRATCH, "noir")
R, N, H, B64 = hm.R, hm.N, hm.H, 1 << 64
OPS = SCHEDULE, RECOVER, CANCEL, SET_RECOVERY = range(4)
plain_note = hm.note


def draw(seed, part):
    return random.Random(f"{CIRCUIT}-{seed}-{part}")


def spread(g, bits):
    """1 to 2^bits - 1, every length as likely"""
    return g.randrange(1, 1 << g.randint(1, bits))


def leaf_index(seed):
    return draw(seed, "index").getrandbits(32)


def scheduled(w, g, live, next_key):
    """pending_commit and pending_eta of a key live by now, or of one that is not"""
    eta = g.randrange(1, w.now + 1) if live else g.randrange(w.now + 1, B64)
    return dict(pending_commit=w.key_commit(next_key), pending_eta=eta)


def vary(w, seed):
    g = draw(seed, "world")
    w.asset = g.randrange(R)
    w.now = 1 + spread(g, 63)
    w.root_time = g.randrange(1, w.now + 1)
    w.time_word = w.now + w.root_time * B64
    w.slot = g.getrandbits(20)
    w.acct_id = H("KS_ACCOUNT", w.slot, w.secret)
    index = 4 if CIRCUIT == "join" else leaf_index(seed)
    w.upper = [0 if not index >> level & 1 and g.random() < 0.5 else word for level, word in enumerate(w.upper, 1)]
    if w.account:
        leaf = dict(hm.ZERO_KS_LEAF, account_id=w.acct_id, version=spread(g, 64), spend_commit=w.key_commit(w.AK))
        state = g.choice(("nothing scheduled", "live", "not live yet"))
        if state == "live":
            leaf.update(scheduled(w, g, True, w.AK), spend_commit=w.key_commit(w.pak))
        elif state == "not live yet":
            leaf.update(scheduled(w, g, False, w.pak))
        w.keystore = dict(is_account=True, slot=w.slot, acc_secret=w.secret, blind=w.blind, leaf=leaf, path=w.ks_path)
        w.ks_root = hm.ks_root(hm.ks_leaf(leaf), w.slot, w.ks_path)
    w.owner = w.owner_with(w.blind)


def rotation(w, g):
    op = g.choice(OPS)
    sk = g.randrange(1, N)
    key = hm.smul(sk, hm.G)
    state = "not live yet" if op == CANCEL else g.choice(("nothing scheduled", "live", "not live yet"))
    old = dict(hm.ZERO_KS_LEAF, account_id=w.acct_id, version=spread(g, 64), spend_commit=w.key_commit(w.AK),
               recovery_commit=w.recovery_commit(key))
    if state != "nothing scheduled":
        old.update(scheduled(w, g, state == "live", key))
    by_other = op in (RECOVER, SET_RECOVERY) or state == "live"
    return dict(op=op, old=old, signer=(key, sk) if by_other else (w.AK, w.ask))


def choices(w, seed, scale):
    """The model's overrides of one seed. scale multiplies every note value; a public amount is scaled here."""
    g = draw(seed, "choices")
    if CIRCUIT == "keystore_rotate":
        return rotation(w, g)
    if CIRCUIT == "keystore_register":
        return dict(recovery=None) if g.random() < 0.5 else {}
    out = {}
    if CIRCUIT in hm.SPENDS and CIRCUIT != "join":
        out["index"] = leaf_index(seed)
    if CIRCUIT in ("withdraw", "rule_withdraw"):
        part = g.randint(0, 1000)
        out.update(amount=part * scale, change=1000 - part)
    if CIRCUIT == "split":
        part = g.randint(0, 1000)
        out.update(amount=part, second=1000 - part)
    if CIRCUIT == "transfer" and g.random() < 0.5:
        out["payee_handle"] = H("HANDLE", g.randrange(R), g.randrange(R))
    if CIRCUIT == "rule_withdraw":
        out["delta"] = g.randint(0, w.now - w.root_time)
    if CIRCUIT == "rule_deposit":
        out["delta"] = spread(g, 64)
    return out


def build_noir():
    spec = importlib.util.spec_from_file_location("variant", os.path.join(SECOND, "scripts", "port-variant-subgroup.py"))
    variant = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(variant)
    variant.DEST = NOIR
    variant.build()


def public_parameters():
    text = open(os.path.join(hm.package_dir(NOIR, CIRCUIT), "src", "main.nr")).read()
    head = re.search(r"\bfn main\((.*?)\) -> pub ", text, re.S).group(1)
    return re.findall(r"^\s*(\w+): pub ", head, re.M)


def run(seed):
    account = seed % 2 == 0 and CIRCUIT not in cv.NO_OWNER
    who = dict(seed=seed, owner="account" if account else "key")
    scale = spread(draw(seed, "scale"), 118)
    hm.note = lambda asset, value, *rest: plain_note(asset, value * scale, *rest)
    try:
        noir, circ, _ = cv.both(CIRCUIT, dict(seed=seed, account=account), lambda w: choices(w, seed, scale),
                                lambda w: vary(w, seed))
        package = honest.stage(NOIR, CIRCUIT, f"seed{seed}", noir)
        ok, returned, text = honest.execute(NBLS, package)
        shutil.rmtree(package)
        if not ok:
            return dict(who, error="the Noir circuit refuses it: " + " ".join(text.split())[-300:])
        prefix = public_parameters()
        return dict(who, prefix=prefix, inputs=cv.js(noir), circom=cv.circom_part(CIRCUIT, noir, circ),
                    words=[hex(w) for w in [*(int(noir[p]) for p in prefix), *returned]])
    except Exception as e:
        return dict(who, error=f"{type(e).__name__}: {e}")


if __name__ == "__main__":
    if CIRCUIT not in hm.CIRCUITS:
        sys.exit(3)
    build_noir()
    with ProcessPoolExecutor(int(os.environ.get("HOWL_JOBS", "6"))) as pool:
        for row in pool.map(run, range(1, COUNT + 1)):
            print(json.dumps(row), flush=True)
