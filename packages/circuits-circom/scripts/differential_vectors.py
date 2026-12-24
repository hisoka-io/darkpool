# SPDX-License-Identifier: Apache-2.0
"""What the second opinion's Noir circuits, in their subgroup variant, say to a set of inputs: one JSON line per case,
appended to a rows file as each case finishes, so a stopped run goes on where it was.

Usage: python3 -B scripts/differential_vectors.py <howl-bls-migration-plan> <scratch folder> <rows file> seeds <circuit> <count>
       python3 -B scripts/differential_vectors.py <howl-bls-migration-plan> <scratch folder> <rows file> files <folder>

seeds: honest random inputs, seeds 1 to <count>. files: every vector under a folder, as the second opinion's
circom_vectors.py writes them. A row holds case, circuit, kind, source, inputs and circom (the shape of those vectors),
prefix (the public parameters of the Noir main), and words (their values, then the words it returns) or refusal. source
is a digest of all that decides the row; rows of another source are dropped. Exits 3 when there is no such circuit.

An even seed has an account owner, an odd one a key owner. On top of the model's draws a seed varies the asset, the
amounts up to 128 bits, the leaf indexes, empty siblings, the blinds, the times, the keystore slot and leaf, the lock,
the payee kind, the recovery key and the rotate op. HOWL_JOBS cases run side by side (6 unless set).
"""
import glob
import hashlib
import importlib.util
import inspect
import json
import os
import random
import re
import shutil
import sys
from concurrent.futures import ProcessPoolExecutor

if len(sys.argv) not in (6, 7) or sys.argv[4] != ("seeds" if len(sys.argv) == 7 else "files"):
    sys.exit("usage: differential_vectors.py <howl-bls-migration-plan> <scratch folder> <rows file> "
             "(seeds <circuit> <count> | files <folder>)")
SECOND, SCRATCH, ROWS = (os.path.abspath(p) for p in sys.argv[1:4])
CIRCUIT = sys.argv[5] if sys.argv[4] == "seeds" else None
sys.path.insert(0, os.path.join(SECOND, "scripts"))
import circom_vectors as cv  # noqa: E402
import honest  # noqa: E402
import howl_model as hm  # noqa: E402

NBLS = os.path.join(SECOND, "ext", "bin", "nbls")
NOIR = os.path.join(SCRATCH, "noir")
R, N, H, B64 = hm.R, hm.N, hm.H, 1 << 64
OPS = SCHEDULE, RECOVER, CANCEL, SET_RECOVERY = range(4)
plain_note = hm.note
# The model's fixed choices that a seed varies: function -> [(text, replacement)].
CHANGE_BLIND = [("w.owner_with(5)", "w.owner_with(w.blinds[0])"), ("change_blind=5", "change_blind=w.blinds[0]")]
VARIED = {
    "_prefix": [("hook_root=0x40b", "hook_root=w.hook_root")],
    "_spend": [("w.psi_in, 0, w.input_key", "w.psi_in, w.parents_in, w.input_key")],
    "withdraw": CHANGE_BLIND + [("recipient=0xABCDEF", "recipient=w.recipient")],
    "transfer": CHANGE_BLIND + [("note(w.asset, 350,", 'note(w.asset, 600 - o.get("amount", 250),')],
    "join": [("w.owner_with(5)", "w.owner_with(w.blinds[0])"), ("blind_out=5", "blind_out=w.blinds[0]"),
             ("w.owner_with(9)", "w.owner_with(w.blinds[1])"), ("else 9,", "else w.blinds[1],"),
             ("w.input_key[0]), 5\n", "w.input_key[0]), w.index_b\n"),
             ("[leaf(b)] + path[1:], [leaf(n)] + w.upper\n", "w.two_paths(leaf(n), i, leaf(b), ib)\n")],
    "split": [("w.owner_with(5)", "w.owner_with(w.blinds[0])"), ("blind_1=5", "blind_1=w.blinds[0]"),
              ("w.owner_with(6)", "w.owner_with(w.blinds[1])"), ("blind_2=6", "blind_2=w.blinds[1]")],
    "keystore_rotate": [("w.now, 11155111,", "w.now, w.chain_id,")],
}


def vary_model():
    for name, edits in VARIED.items():
        text = inspect.getsource(getattr(hm, name))
        for old, new in edits:
            assert text.count(old) == 1, f"{name}: {old!r} found {text.count(old)} times"
            text = text.replace(old, new)
        exec(text, vars(hm))
        if name in hm.CIRCUITS:
            hm.CIRCUITS[name] = getattr(hm, name)


vary_model()  # here, not in main: the worker processes import this file


def draw(seed, part):
    return random.Random(f"{CIRCUIT}-{seed}-{part}")


def spread(g, bits):
    """1 to 2^bits - 1, every length as likely"""
    return g.randrange(1, 1 << g.randint(1, bits))


def leaf_indexes(seed):
    """Two leaf indexes in order, the level where their paths meet as likely as any other."""
    g = draw(seed, "index")
    first, meet = g.getrandbits(32), g.randrange(32)
    first &= ~(1 << meet)
    return first, (first >> meet | 1) << meet | g.getrandbits(meet)


def siblings(g, index, levels):
    """Random siblings; one on the right may be empty."""
    return [0 if not index >> level & 1 and g.random() < 0.5 else g.randrange(1, R) for level in levels]


def two_paths(seed):
    def paths(leaf_a, a, leaf_b, b):
        g, meet = draw(seed, "paths"), (a ^ b).bit_length() - 1
        below_a, below_b = siblings(g, a, range(meet)), siblings(g, b, range(meet))
        above = siblings(g, a, range(meet + 1, 32))
        return ([*below_a, hm.fold(leaf_b, b, below_b, True), *above], [*below_b, hm.fold(leaf_a, a, below_a, True), *above])
    return paths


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
    w.hook_root, w.recipient, w.chain_id = g.randrange(R), g.getrandbits(160), g.getrandbits(64)
    w.blinds, w.parents_in = [g.randrange(R), g.randrange(R)], g.getrandbits(65)
    first, w.index_b = leaf_indexes(seed)
    w.two_paths = two_paths(seed)
    w.upper = siblings(g, first, range(1, 32))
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
    if CIRCUIT in hm.SPENDS:
        out["index"] = leaf_indexes(seed)[0]
    if CIRCUIT in ("withdraw", "rule_withdraw"):
        part = g.randint(0, 1000)
        out.update(amount=part * scale, change=1000 - part)
    if CIRCUIT == "split":
        part = g.randint(0, 1000)
        out.update(amount=part, second=1000 - part)
    if CIRCUIT == "transfer":
        out["amount"] = g.randint(0, 600)
        if g.random() < 0.5:
            out["payee_handle"] = H("HANDLE", g.randrange(R), g.randrange(R))
    if CIRCUIT == "rule_withdraw":
        out["delta"] = g.randint(0, w.now - w.root_time)
    if CIRCUIT == "rule_deposit":
        out["delta"] = spread(g, 64)
    return out


def kind(owner, inputs):
    if "op" in inputs:
        return f"op {inputs['op']}"
    if "has_recovery" in inputs:
        return "recovery key" if inputs["has_recovery"] else "no recovery key"
    payee = ", account payee" if inputs.get("payee_is_account") else ", key payee" if "payee_is_account" in inputs else ""
    return f"{owner} owner{payee}"


def build_noir():
    spec = importlib.util.spec_from_file_location("variant", os.path.join(SECOND, "scripts", "port-variant-subgroup.py"))
    variant = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(variant)
    variant.DEST = NOIR
    variant.build()


def digest(paths, *words):
    h = hashlib.sha256(json.dumps(words).encode())
    for p in paths:
        with open(p, "rb") as f:
            h.update(hashlib.sha256(f.read()).digest())
    return h.hexdigest()


def deciding_files():
    noir = [os.path.join(d, f) for d, _, files in os.walk(NOIR) for f in files if f.endswith((".nr", ".toml"))]
    return [os.path.abspath(__file__), NBLS, *sorted(glob.glob(os.path.join(SECOND, "scripts", "*.py"))), *sorted(noir)]


def public_parameters(circuit):
    text = open(os.path.join(hm.package_dir(NOIR, circuit), "src", "main.nr")).read()
    head = re.search(r"\bfn main\((.*?)\) -> pub ", text, re.S).group(1)
    return re.findall(r"^\s*(\w+): pub ", head, re.M)


def answer(circuit, case, inputs):
    """What the Noir circuit says: its statement words, or the assertion that fails."""
    package = honest.stage(NOIR, circuit, re.sub(r"\W+", "_", case), inputs)
    ok, returned, text = honest.execute(NBLS, package)
    shutil.rmtree(package)
    prefix = public_parameters(circuit)
    if ok:
        return dict(prefix=prefix, words=[hex(w) for w in [*(int(inputs[p]) for p in prefix), *returned]])
    said = " ".join(text.split())[-300:]
    if "Failed assertion" not in text:
        raise RuntimeError(f"{circuit} {case}: no answer from the Noir circuit: {said}")
    return dict(prefix=prefix, refusal=said)


def seed_row(job):
    seed, source = job
    account = seed % 2 == 0 and CIRCUIT not in cv.NO_OWNER
    scale = spread(draw(seed, "scale"), 118)
    hm.note = lambda version, asset, value, *rest: plain_note(version, asset, value * scale, *rest)
    noir, circ, _ = cv.both(CIRCUIT, dict(seed=seed, account=account), lambda w: choices(w, seed, scale),
                            lambda w: vary(w, seed))
    inputs = cv.js(noir)
    return dict(case=f"seed {seed}", circuit=CIRCUIT, kind=kind("account" if account else "key", noir), source=source,
                inputs=inputs, circom=cv.circom_part(CIRCUIT, noir, circ), **answer(CIRCUIT, f"seed{seed}", noir))


def ints(x):
    if isinstance(x, str):
        return int(x, 16)
    if isinstance(x, dict):
        return {k: ints(v) for k, v in x.items()}
    return [ints(v) for v in x] if isinstance(x, list) else x


def file_row(job):
    case, path, source = job
    v = json.load(open(path))
    kept = {k: v[k] for k in ("inputs", "circom", "circom_alt", "public", "expect") if k in v}
    return dict(case=case, circuit=v["circuit"], kind=v["expect"] if "expect" in v else "honest", source=source, **kept,
                **answer(v["circuit"], case, ints(v["inputs"])))


def main():
    build_noir()
    files = deciding_files()
    if CIRCUIT:
        source = digest(files, CIRCUIT)
        run, jobs = seed_row, {f"seed {s}": (s, source) for s in range(1, int(sys.argv[6]) + 1)}
    else:
        folder, base = os.path.abspath(sys.argv[5]), digest(files)
        run, jobs = file_row, {}
        for path in sorted(glob.glob(os.path.join(folder, "**", "*.json"), recursive=True)):
            case = os.path.relpath(path, folder)
            jobs[case] = (case, path, digest([path], base))
    kept, sources = {}, {job[-1] for job in jobs.values()}
    if os.path.exists(ROWS):
        for line in open(ROWS):
            try:
                row = json.loads(line)
            except json.JSONDecodeError:  # the line a stop cut short
                continue
            if row["source"] in sources:
                kept[row["case"]] = line
    with open(ROWS + ".part", "w") as f:
        f.writelines(kept.values())
    os.replace(ROWS + ".part", ROWS)
    todo = [job for case, job in jobs.items() if case not in kept]
    with open(ROWS, "a") as f, ProcessPoolExecutor(int(os.environ.get("HOWL_JOBS", "6"))) as pool:
        for row in pool.map(run, todo):
            f.write(json.dumps(row) + "\n")
            f.flush()


if __name__ == "__main__":
    if CIRCUIT and CIRCUIT not in hm.CIRCUITS:
        sys.exit(3)
    main()
