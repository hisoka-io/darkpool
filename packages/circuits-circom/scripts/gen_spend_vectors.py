# SPDX-License-Identifier: Apache-2.0
"""Writes test/vectors/spend.json for spend.circom from the second opinion's Python model.

Usage: python3 scripts/gen_spend_vectors.py <path to howl-bls-migration-plan> <output json>

The file holds accepted inputs with every output the model predicts, and forged inputs. Each forged input names the
one rule of the statement it breaks and carries the outputs the formulas give once that rule is gone, which is what a
circuit with that check removed must return. The statement is written here a second time (authorize, input_key,
open_input below) from the specification and from the model's hashes and curve arithmetic, never from the circom.
A forged input with an empty "plants" list is only refused; the others must pass every planted fault they name
(test/faults/spend_inputs.json).
"""
import functools
import json
import os
import random
import sys

if len(sys.argv) != 3:
    sys.exit("usage: gen_spend_vectors.py <howl-bls-migration-plan> <out.json>")
sys.path.insert(0, os.path.join(os.path.abspath(sys.argv[1]), "scripts"))
import howl_model as hm  # noqa: E402
from edcurves import on_curve  # noqa: E402
from gen_core_model import NOTE_VERSION  # noqa: E402

R, N, G, H, TAGS = hm.R, hm.N, hm.G, hm.H, hm.TAGS
B32, B64, B128 = hm.B32, hm.B64, hm.B128
OFFSET, IDENTITY = hm.OFFSET, hm.IDENTITY
assert R == 0x73EDA753299D7D483339D80809A1D80553BDA402FFFE5BFEFFFFFFFF00000001
assert N == 0x0E7DB4EA6533AFA906673B0101343B00A6682093CCC81082D0970E5ED6F72CB7
assert OFFSET == (1 << 251) + 1 and IDENTITY == (1, 0) and hm.smul(N, G) == IDENTITY
assert H(None, 1, 2, 3) == 0x2D7646F06BEF55390756551DE81098AD1871B4A3362BC898C1E82BF3D3D7DBEF
assert H("OWNER", 1, 2, 3) == 0x3BE55BC8F3E3C8498AC5BCCC3600B7303C9DDCDF8A13991960FF6B7D9E194A8A
assert TAGS["NF"] == 0xF70DE79C250C01E8 and TAGS["KS_KEY"] == 0xF84BEE3BAE687162

NOTE = ("note_version", "asset_id", "note_type", "conditions_hash", "value", "owner", "psi", "parents", "c_mint_x")
VERSION, ASSET, TYPE, CONDITIONS, VALUE, OWNER, PSI, PARENTS, C_MINT_X = range(9)
AUTHORIZE_IN = ("ak", "ak_eighth", "nk_word", "owner_tag", "keystore_is_account", "keystore_slot",
                "keystore_acc_secret", "keystore_blind", "keystore_leaf", "keystore_path", "ks_root", "time_word")
SEEDS = range(20261221, 20261226)
INV8 = pow(8, -1, N)
ZERO_WORD = N - OFFSET
rng = random.Random(20261223)

on = lambda p: on_curve(hm.CV, hm.swap(p))
word_mul = functools.lru_cache(None)(lambda u, p: hm.smul(OFFSET + u, p))
in_subgroup = lambda p, eighth: on(eighth) and hm.smul(8, eighth) == p and p != IDENTITY


def pick_hash(pick, a, b):
    """hash_3_or_3 as its one permutation computes it for any pick."""
    words = [(x + pick * (y - x)) % R for x, y in zip(a, b)]
    return hm.permute(words + [(3 * B64 + TAGS["OWNER"] + pick * (TAGS["OWNER_ACCOUNT"] - TAGS["OWNER"])) % R])[0]


assert pick_hash(0, [1, 2, 3], [4, 5, 6]) == H("OWNER", 1, 2, 3)
assert pick_hash(1, [1, 2, 3], [4, 5, 6]) == H("OWNER_ACCOUNT", 4, 5, 6)


def authorize(c):
    """(outputs by the formulas alone, the rules these inputs break)"""
    bad = []
    if not in_subgroup(c["ak"], c["ak_eighth"]):
        bad.append("ak-subgroup")
    nk_pub = word_mul(c["nk_word"], G)
    if nk_pub == IDENTITY:
        bad.append("nk-identity")
    pick, slot, tag, leaf = c["keystore_is_account"], c["keystore_slot"], c["owner_tag"], c["keystore_leaf"]
    if pick not in (0, 1):
        bad.append("is-account-bool")
    if slot >= 1 << 20:
        bad.append("slot-range")
    slot %= 1 << 20  # the account and the path both read the 20 bits of the split, whatever the word
    account = H("KS_ACCOUNT", slot, c["keystore_acc_secret"])
    handle = H("HANDLE", account, c["keystore_blind"])
    if tag == 0:
        bad.append("owner-tag-zero")
    owner = pick_hash(pick, [c["ak"][0], nk_pub[0], tag], [handle, nk_pub[0], tag])
    if c["time_word"] >= B128:
        bad.append("time-range")
    now, root_time = c["time_word"] % B64, (c["time_word"] >> 64) % B64
    if leaf[5] >= B64:
        bad.append("eta-range")
    live = leaf[4] if leaf[4] != 0 and now >= leaf[5] else leaf[2]
    if pick != 0:
        if leaf[0] != account:
            bad.append("leaf-account")
        if H("KS_KEY", account, *c["ak"]) != live:
            bad.append("leaf-key")
        if hm.ks_root(H("KS_LEAF", *leaf), slot, c["keystore_path"]) != c["ks_root"]:
            bad.append("keystore-root")
    return dict(owner=owner, nk_x=nk_pub[0], account_id=account, now=now, root_time=root_time), bad


def input_key(c):
    bad = [] if in_subgroup(c["c_mint"], c["c_mint_eighth"]) else ["c-mint-subgroup"]
    return dict(shared_x=word_mul(c["nk_word"], c["c_mint"])[0] if on(c["c_mint"]) else None), bad


def open_input(o):
    note, index, bad = o["note"], o["index"], []
    if note[VERSION] != NOTE_VERSION:
        bad.append("note-version")
    if note[OWNER] != o["owner"]:
        bad.append("note-owner")
    if note[CONDITIONS] != o["rule"]:
        bad.append("note-rule")
    if note[C_MINT_X] != o["c_mint_x"]:
        bad.append("note-c-mint")
    if note[VALUE] >= B128:
        bad.append("value-range")
    if index >= B32:
        bad.append("index-range")
    if any(sib == 0 and index >> level & 1 for level, sib in enumerate(o["path"])):
        bad.append("empty-level-bit")
    root = hm.note_root(hm.leaf(dict(zip(NOTE, note))), index % B32, o["path"])
    nullifier = None if o["shared_x"] is None else H("NF", o["shared_x"], note[PSI], index)
    return dict(nullifier=nullifier, root=root), bad


def open_args(c, **over):
    """OpenInput's inputs as the entry circuits wire them from Authorize and InputKey."""
    return dict(dict(note=c["note"], owner=authorize(c)[0]["owner"], shared_x=input_key(c)[0]["shared_x"],
                     c_mint_x=c["c_mint"][0], index=c["index"], path=c["path"], rule=c["rule"]), **over)


def spend_core(c):
    a, bad_a = authorize(c)
    k, bad_k = input_key(c)
    o, bad_o = open_input(open_args(c))
    by_account = H("OWNER_ACCOUNT", H("HANDLE", a["account_id"], c["blind"]), a["nk_x"], c["owner_tag"])
    self_owner = (a["owner"] + c["keystore_is_account"] * (by_account - a["owner"])) % R
    return dict(a, **k, **o, self_owner=self_owner), bad_a + bad_k + bad_o


def set_nk(w, s):
    w.nk, w.NK = s, hm.smul(s, G)
    w.owner = w.owner_with(w.blind)


def world_case(w):
    """The spend half of the model's withdraw for one world, checked word for word against the model's own values."""
    inp, pub, facts = hm.withdraw(w)
    ks, n = inp["keystore"], inp["old_note"]
    c = dict(ak=inp["ak"], ak_eighth=hm.eighth(inp["ak"]), nk_word=hm.scalar_word(inp["nk"]),
             owner_tag=inp["owner_tag"], keystore_is_account=int(ks["is_account"]), keystore_slot=ks["slot"],
             keystore_acc_secret=ks["acc_secret"], keystore_blind=ks["blind"],
             keystore_leaf=[ks["leaf"][k] for k in hm.KS_FIELDS], keystore_path=list(ks["path"]),
             ks_root=inp["ks_root"], time_word=inp["time_word"], c_mint=inp["c_mint"],
             c_mint_eighth=hm.eighth(inp["c_mint"]), note=[n[k] for k in NOTE], index=inp["old_note_index"],
             path=list(inp["old_note_path"]), rule=0, blind=inp["change_blind"])
    out, bad = spend_core(c)
    assert bad == [], bad
    assert out["owner"] == w.owner == n["owner"] and out["nk_x"] == w.NK[0]
    assert out["shared_x"] == hm.smul(w.nk, w.C)[0]
    assert out["nullifier"] == pub[8] == facts["nullifier"] and out["root"] == pub[9] == facts["root"]
    assert out["self_owner"] == inp["change_note"]["owner"] == w.owner_with(inp["change_blind"])
    assert (out["now"], out["root_time"]) == (w.now, w.root_time)
    return c


def with_note(c, **fields):
    note = list(c["note"])
    for k, v in fields.items():
        note[NOTE.index(k)] = v
    return dict(c, note=note)


def with_leaf(c, slot=None, ak=None, **fields):
    """An account case with its keystore leaf rewritten at `slot` and the keystore root, owner and note following."""
    slot = c["keystore_slot"] if slot is None else slot
    account = H("KS_ACCOUNT", slot, c["keystore_acc_secret"])
    leaf = dict(zip(hm.KS_FIELDS, c["keystore_leaf"]))
    if slot != c["keystore_slot"]:
        leaf.update(account_id=account, spend_commit=H("KS_KEY", account, *c["ak"]))
    leaf.update(fields)
    words = [leaf[k] for k in hm.KS_FIELDS]
    out = dict(c, keystore_slot=slot, keystore_leaf=words,
               ks_root=hm.ks_root(H("KS_LEAF", *words), slot, c["keystore_path"]))
    if ak is not None:
        out.update(ak=ak, ak_eighth=hm.eighth(ak))
    return with_note(out, owner=authorize(out)[0]["owner"])


hx = lambda v: hex(v % R)


def js(v):
    if v is None:
        return None
    if isinstance(v, int):
        return hx(v)
    if isinstance(v, dict):
        return {k: js(x) for k, x in v.items()}
    return [js(x) for x in v]


cases, forgeries = {}, []


bases = {}


def accept(label, c, base=None):
    """One accepted case; with `base` it is written as the words that differ from that case."""
    out, bad = spend_core(c)
    assert bad == [], (label, bad)
    assert label not in cases
    if base is None and len(cases) >= 2 * len(SEEDS):
        base = "account-20261221" if c["keystore_is_account"] else "key-20261221"
    cases[label], bases[label] = c, base
    return c


def forge(name, template, base, breaks, plants=None, **change):
    """One forged input of `template`: base case `base` with `change` written over it; it breaks exactly `breaks`."""
    c = cases[base]
    if template == "OpenInput":
        args = open_args(c, **change)
        out, bad = open_input(args)
    elif template == "InputKey":
        out, bad = input_key(dict(c, **change))
    elif template == "Authorize":
        out, bad = authorize(dict(c, **change))
    else:
        out, bad = spend_core(dict(c, **change))
    assert bad == breaks.split("+"), (name, bad)
    assert all(k in (open_args(c) if template == "OpenInput" else c) for k in change), name
    forgeries.append(dict(name=name, template=template, base=base, rule=breaks,
                          plants=[breaks] if plants is None else plants, set=js(change), planted=js(out)))


# The model's worlds, one key owner and one account owner per seed.
for seed in SEEDS:
    for account in (False, True):
        accept(f"{'account' if account else 'key'}-{seed}", world_case(hm.World(seed, account, policy="subgroup", rule="circom")))
KEY, ACCT = cases["key-20261221"], cases["account-20261221"]
assert KEY["keystore_is_account"] == 0 and ACCT["keystore_is_account"] == 1

# Scalar words: the ends of the word range, and two words of one scalar.
aliases = []
for label, u in (("nk word 0", 0), ("nk word 3", 3), ("nk word 0x1234", 0x1234), ("nk word 2^252 - 1 - n", (1 << 252) - 1 - N)):
    w = hm.World(SEEDS[0], False, policy="subgroup", rule="circom")
    set_nk(w, (OFFSET + u) % N)
    c = world_case(w)
    assert c["nk_word"] == u, label
    accept(label, c)
    if u + N < 1 << 252:
        assert spend_core(dict(c, nk_word=u + N)) == spend_core(c)
        aliases.append(dict(base=label, nk_word=hx(u), other_word=hx(u + N)))
assert len(aliases) == 4 and aliases[3]["other_word"] == hx((1 << 252) - 1)
assert ZERO_WORD + N >= 1 << 252 and word_mul(ZERO_WORD, G) == IDENTITY

# Notes: value ends, the words no input check reads, a rule, and tree positions.
accept("value 0", with_note(KEY, value=0))
accept("value 2^128 - 1", with_note(KEY, value=B128 - 1))
accept("unchecked note words", with_note(KEY, asset_id=R - 1, note_type=5, parents=R - 1))
RULE = H("RULE", 1, 0, 3600, 0, 0, 0, 0, 0, 0)
accept("note under its rule", dict(with_note(KEY, conditions_hash=RULE), rule=RULE))
accept("index 0, empty path", dict(KEY, index=0, path=[0] * 32))
accept("index 2^32 - 1", dict(KEY, index=B32 - 1))
accept("empty sibling at level 0", dict(KEY, index=6, path=[0] + KEY["path"][1:]))
accept("empty levels 0, 1, 3 and 31", dict(KEY, index=4, path=[0, 0, KEY["path"][2], 0] + KEY["path"][4:31] + [0]))

# Time words.
for label, t in (("time word 0", 0), ("time word 2^64 - 1", B64 - 1), ("time word 2^64", B64), ("time word 2^128 - 1", B128 - 1)):
    accept(label, dict(KEY, time_word=t))
    accept(f"account, {label}", dict(ACCT, time_word=t))

# Key owner: the keystore words are free inside their ranges.
junk = lambda: rng.randrange(1, R)
accept("key owner, junk keystore", dict(KEY, keystore_slot=rng.randrange(1 << 20), keystore_acc_secret=junk(),
                                        keystore_blind=junk(), keystore_leaf=[junk() for _ in range(5)] + [rng.randrange(B64)],
                                        keystore_path=[junk() for _ in range(20)], ks_root=junk()))
accept("key owner, keystore words at their range ends", dict(KEY, keystore_slot=(1 << 20) - 1, keystore_acc_secret=R - 1,
                                                             keystore_blind=R - 1, keystore_leaf=[R - 1] * 5 + [B64 - 1],
                                                             keystore_path=[R - 1] * 20, ks_root=R - 1))
for label in ("key owner, junk keystore", "key owner, keystore words at their range ends"):
    assert all(authorize(cases[label])[0][k] == authorize(KEY)[0][k] for k in ("owner", "nk_x"))

# Account owner: slots at both ends, and a scheduled key before and after its time.
accept("account at slot 0", with_leaf(ACCT, slot=0))
accept("account at slot 2^20 - 1", with_leaf(ACCT, slot=(1 << 20) - 1))
NOW = authorize(ACCT)[0]["now"]
AK, AK2 = ACCT["ak"], hm.smul(rng.randrange(1, N), G)
NEXT = H("KS_KEY", ACCT["keystore_leaf"][0], *AK2)
accept("stored key, scheduled key not due", with_leaf(ACCT, version=2, pending_commit=NEXT, pending_eta=NOW + 1))
accept("stored key, eta 2^64 - 1", with_leaf(ACCT, version=2, pending_commit=NEXT, pending_eta=B64 - 1))
accept("stored key, eta past and nothing scheduled", with_leaf(ACCT, pending_eta=NOW - 5))
accept("scheduled key, due now", with_leaf(ACCT, ak=AK2, version=2, pending_commit=NEXT, pending_eta=NOW))
accept("scheduled key, eta 0", with_leaf(ACCT, ak=AK2, version=2, pending_commit=NEXT, pending_eta=0))
assert cases["scheduled key, due now"]["note"] == ACCT["note"]

# Points outside the prime-order subgroup.
T2, T4, T8 = (R - 1, 0), (0, hm.sqrt(R - 1)), hm.small_order_point(rng)
assert all(on(p) for p in (T2, T4, T8)) and hm.smul(2, T2) == IDENTITY and hm.smul(2, T4) == T2 and hm.smul(4, T8) == T2
part = {2: T2, 4: T4, 8: T8}


def bad_points(p):
    """Six points beside p that the key rule refuses, each with the best eighth a prover could offer."""
    off = (p[0], (p[1] + 1) % R)
    assert not on(off)
    out = [("off the curve", off, hm.eighth(p)), ("the identity", IDENTITY, IDENTITY), ("of order 2", T2, IDENTITY),
           ("of order 4", T4, T8), ("of order 8", T8, IDENTITY), ("G plus a point of order 2", hm.padd(G, T2), None)]
    return [(label, q, hm.smul(INV8, q) if e is None else e) for label, q, e in out]


# Authorize.
forge("nk word of the zero scalar, key owner", "Authorize", "key-20261221", "nk-identity", nk_word=ZERO_WORD)
forge("nk word of the zero scalar, account owner", "Authorize", "account-20261221", "nk-identity", nk_word=ZERO_WORD)
for k in (2, 4, 8):
    p = hm.padd(AK, part[k])
    forge(f"ak plus a point of order {k}", "Authorize", "key-20261221", "ak-subgroup", ak=p, ak_eighth=hm.smul(INV8, p))
for label, p, e in bad_points(AK):
    forge(f"ak {label}", "Authorize", "key-20261221", "ak-subgroup", ak=p, ak_eighth=e)
p = hm.padd(AK, T8)
named = with_leaf(ACCT, spend_commit=H("KS_KEY", ACCT["keystore_leaf"][0], *p))
forge("account key plus a point of order 8, named by its leaf", "Authorize", "account-20261221", "ak-subgroup",
      ak=p, ak_eighth=hm.smul(INV8, p), keystore_leaf=named["keystore_leaf"], ks_root=named["ks_root"])
forge("owner tag 0", "Authorize", "key-20261221", "owner-tag-zero", plants=[], owner_tag=0)
forge("is_account 2", "Authorize", "account-20261221", "is-account-bool", keystore_is_account=2)
forge("is_account r - 1", "Authorize", "account-20261221", "is-account-bool", keystore_is_account=R - 1)
forge("key owner, slot 2^20", "Authorize", "key-20261221", "slot-range", keystore_slot=1 << 20)
forge("key owner, slot r - 1", "Authorize", "key-20261221", "slot-range", plants=[], keystore_slot=R - 1)
forge("key owner, pending eta 2^64", "Authorize", "key-20261221", "eta-range", keystore_leaf=[0] * 5 + [B64])
forge("key owner, pending eta r - 1", "Authorize", "key-20261221", "eta-range", keystore_leaf=[0] * 5 + [R - 1])
forge("time word 2^128", "Authorize", "key-20261221", "time-range", time_word=B128)
forge("time word 2^128 more than the honest one", "Authorize", "account-20261221", "time-range", time_word=B128 + ACCT["time_word"])
forge("time word r - 1", "Authorize", "key-20261221", "time-range", plants=[], time_word=R - 1)
foreign = with_leaf(ACCT, account_id=H("KS_ACCOUNT", ACCT["keystore_slot"], junk()))
forge("leaf of a foreign account naming the spender's key", "Authorize", "account-20261221", "leaf-account",
      keystore_leaf=foreign["keystore_leaf"], ks_root=foreign["ks_root"])
forge("key the leaf does not name", "Authorize", "account-20261221", "leaf-key", ak=AK2, ak_eighth=hm.eighth(AK2))
forge("scheduled key before its time", "Authorize", "stored key, scheduled key not due", "leaf-key", ak=AK2, ak_eighth=hm.eighth(AK2))
forge("stored key after the scheduled key took over", "Authorize", "scheduled key, due now", "leaf-key", ak=AK, ak_eighth=hm.eighth(AK))
forge("keystore root plus 1", "Authorize", "account-20261221", "keystore-root", ks_root=(ACCT["ks_root"] + 1) % R)
forge("keystore root 0", "Authorize", "account-20261221", "keystore-root", ks_root=0)
forge("leaf shown at the next slot", "Authorize", "account-20261221", "keystore-root", plants=["keystore-root", "slot-second-split"],
      ks_root=hm.ks_root(H("KS_LEAF", *ACCT["keystore_leaf"]), ACCT["keystore_slot"] + 1, ACCT["keystore_path"]))
forgeries.append(dict(name="nk bit 0 written as 2", template="Authorize", base="key-20261221", rule="nk-bits",
                      plants=["nk-bits"], set=dict(nk_bit=[0, "0x2"]), planted=None))
forgeries.append(dict(name="nk bit 251 written as r - 1", template="Authorize", base="key-20261221", rule="nk-bits",
                      plants=["nk-bits"], set=dict(nk_bit=[251, hx(R - 1)]), planted=None))

# InputKey.
C = KEY["c_mint"]
for k in (2, 4, 8):
    p = hm.padd(C, part[k])
    forge(f"c_mint plus a point of order {k}", "InputKey", "key-20261221", "c-mint-subgroup", c_mint=p, c_mint_eighth=hm.smul(INV8, p))
for label, p, e in bad_points(C):
    forge(f"c_mint {label}", "InputKey", "key-20261221", "c-mint-subgroup",
          plants=["c-mint-subgroup"] if label.startswith("G plus") else [], c_mint=p, c_mint_eighth=e)

# OpenInput.
other_x = hm.smul(rng.randrange(1, N), G)[0]
forge("c_mint that is not the note's", "OpenInput", "key-20261221", "note-c-mint", c_mint_x=other_x)
forge("note with a rule, opened with none", "OpenInput", "key-20261221", "note-rule",
      **{"note": with_note(KEY, conditions_hash=RULE)["note"]})
forge("note without a rule, opened under one", "OpenInput", "key-20261221", "note-rule", rule=RULE)
for other in (NOTE_VERSION - 1, NOTE_VERSION + 1, 0):
    forge(f"note version {other}", "OpenInput", "key-20261221", "note-version",
          **{"note": with_note(KEY, note_version=other)["note"]})
forge("owner that is not the note's", "OpenInput", "key-20261221", "note-owner", owner=ACCT["note"][OWNER])
forge("note of another owner", "OpenInput", "key-20261221", "note-owner", **{"note": with_note(KEY, owner=ACCT["note"][OWNER])["note"]})
forge("index 4 + 2^32", "OpenInput", "key-20261221", "index-range", index=4 + B32)
forge("index r - 1", "OpenInput", "key-20261221", "index-range", plants=[], index=R - 1)
forge("note value 2^128", "OpenInput", "key-20261221", "value-range", **{"note": with_note(KEY, value=B128)["note"]})
forge("note value r - 1", "OpenInput", "key-20261221", "value-range", **{"note": with_note(KEY, value=R - 1)["note"]})
forge("index bit set at an empty level", "OpenInput", "key-20261221", "empty-level-bit", plants=[],
      path=KEY["path"][:2] + [0] + KEY["path"][3:])
second = [f for f in forgeries if f["name"] == "index 4 + 2^32"][0]["planted"]
assert second["root"] == hx(spend_core(KEY)[0]["root"]) and second["nullifier"] != hx(spend_core(KEY)[0]["nullifier"])

# The templates wired together.
forge("another owner tag, key owner", "SpendCore", "key-20261221", "note-owner", owner_tag=junk())
forge("another owner tag, account owner", "SpendCore", "account-20261221", "note-owner", owner_tag=junk())
forge("another nullifier key", "SpendCore", "key-20261221", "note-owner", nk_word=hm.scalar_word(rng.randrange(1, N)))
p = hm.padd(C, T8)
forge("c_mint plus a point of order 8, note unchanged", "SpendCore", "key-20261221", "c-mint-subgroup+note-c-mint",
      plants=[], c_mint=p, c_mint_eighth=hm.smul(INV8, p))

# SelfOwner beside the model's own owner_with.
self_owners = []
for account in (False, True):
    w = hm.World(SEEDS[0], account, policy="subgroup", rule="circom")
    base = dict(is_account=int(account), owner=w.owner, account_id=H("KS_ACCOUNT", w.keystore["slot"], w.keystore["acc_secret"]),
                nk_x=w.NK[0], owner_tag=w.tag)
    for blind in (0, 5, w.blind, R - 1):
        self_owners.append(js(dict(base, blind=blind, out=w.owner_with(blind))))
assert self_owners[6]["out"] == self_owners[6]["owner"] and self_owners[0]["out"] == self_owners[1]["out"]



def written(label, c):
    out, base = spend_core(c)[0], bases[label]
    if base is None:
        return dict(label=label, input=js(c), expect=js(out))
    return dict(label=label, base=base, set=js({k: v for k, v in c.items() if cases[base][k] != v}), expect=js(out))


used = {p for f in forgeries for p in f["plants"]}
assert {f["rule"] for f in forgeries if "+" not in f["rule"]} - used == {"empty-level-bit", "owner-tag-zero"}, used
doc = dict(source="howl_model.py worlds under the subgroup policy, seeds 20261221 to 20261225; extras drawn with seed 20261223",
           zero_word=hx(ZERO_WORD), aliases=aliases,
           cases=[written(label, c) for label, c in cases.items()],
           forgeries=forgeries, self_owners=self_owners)
os.makedirs(os.path.dirname(os.path.abspath(sys.argv[2])), exist_ok=True)
with open(sys.argv[2], "w") as f:
    json.dump(doc, f, indent=1)
    f.write("\n")
print(f"{len(cases)} accepted cases, {len(forgeries)} forged inputs, {len(self_owners)} self owners -> {sys.argv[2]}")
