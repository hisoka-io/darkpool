# SPDX-License-Identifier: Apache-2.0
"""Writes test/vectors/mint.json from the reference model's note, cipher and curve functions.

Usage: python3 scripts/gen_mint_vectors.py <path to howl_model.py> <output json>
"cases" are honest inputs with the words the mint templates must return; "base: <template>" is the honest case every
refused input of that template departs from. "refused" are inputs that break one check each; their "outputs" are what
the formulas give when that one check is absent, which is what a circuit with the check removed must return. An
ephemeral is given as its 252-bit word u ("eph_word", the circuit takes its bits) and stands for 2^251 + 1 + u mod n.
"""
import functools
import importlib.util
import json
import random
import sys

if len(sys.argv) != 3:
    sys.exit("usage: gen_mint_vectors.py <howl_model.py> <out.json>")

spec = importlib.util.spec_from_file_location("howl_model", sys.argv[1])
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
from gen_core_model import NOTE_VERSION, core_state, mint_core  # noqa: E402

R, N, G, OFFSET = m.R, m.N, m.G, m.OFFSET
smul = functools.lru_cache(maxsize=None)(m.smul)
eighth = functools.lru_cache(maxsize=None)(m.eighth)
assert R == 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001, "field is BLS12-381 Fr"
assert N == 0x0e7db4ea6533afa906673b0101343b00a6682093ccc81082d0970e5ed6f72cb7, "Jubjub prime order"
assert OFFSET == (1 << 251) + 1, "scalar word offset"
assert G == (0x1d523cf1ddab1a1793132e78c866c0c33e26ba5cc220fed7cc3f870e59d292aa,
             0x11dafe5d23e1218086a365b99fbf3d3be72f6afd7d1f72623e6b071492d1122b), "generator"
assert smul(N, G) == m.IDENTITY == (1, 0), "n * G is the identity"
assert m.H("PSI", 7) == 0x5e969d26914a3aefa4b31427f9a26afda0cc8bd7f469f35ba080e41f6b349aff, "H(PSI, [7])"
assert m.encrypt("ENC", 0x1234, 0x5678, [0] * 7)[::3] == [
    0x227e2dbaa88023402a54c72cba701623a724e373d9e10decb6675e40fcfdbc9c,
    0x056ffe21dbe70aa1bc3bf1596ad8551ee21d872883b6ecf79a82efde880253c2,
    0x4c67c82c5ff471fa598d8de7b2f1be29a82b80041cfd7631203460af5d395cfe], "keystream(ENC, 0x1234, 0x5678)"

B64, B128, W252 = 1 << 64, 1 << 128, 1 << 252
NOTE_FIELDS = ("note_version", "asset_id", "note_type", "conditions_hash", "value", "owner", "psi", "parents", "c_mint_x")
SEED = 20261222
w = m.World(seed=SEED, policy="subgroup")
wa = m.World(seed=SEED, account=True, policy="subgroup")
rng = random.Random(SEED + 1)
K = w.C
assert smul(8, eighth(K)) == K and K != m.IDENTITY

hexw = hex
point = lambda p: [hexw(p[0]), hexw(p[1])]
word_of = m.scalar_word


def psi_of(u, k=K):
    return m.H("PSI", smul(OFFSET + u, k)[0])


def note(u, asset=0x1234, value=1000, owner=None, parents=0, note_type=0, rule=0, key=K, **over):
    n = w.note(asset, value, w.owner if owner is None else owner, psi_of(u, key), parents, key[0], rule)
    n["note_type"] = note_type
    n.update(over)
    return n


def payee(account=False, **over):
    """The address a payment names: a key address carries AK, an account address its handle."""
    p = dict(is_account=0, ak=w.pak, ak_eighth=eighth(w.pak), handle=0, nk_x=w.pnk[0], owner_tag=w.ptag,
             view=w.pview, view_eighth=eighth(w.pview))
    if account:
        p.update(is_account=1, ak=(0, 0), ak_eighth=m.IDENTITY, handle=m.H("HANDLE", wa.acct_id, wa.blind))
    p.update(over)
    return p


def payee_owner(p):
    if p["is_account"]:
        return m.H("OWNER_ACCOUNT", p["handle"], p["nk_x"], p["owner_tag"])
    return m.H("OWNER", p["ak"][0], p["nk_x"], p["owner_tag"])


def formulas(template, n, u, k, nk_x, pay=None, memo=()):
    """SPEC section 8 with no check at all. The scalar is the integer 2^251 + 1 + u, as the circuit multiplies it."""
    s = OFFSET + u
    cek = smul(s, k)[0]
    partial = template == "MintPartial"
    core = m.core(n) if template == "MintSelfUnderRule" else mint_core(m, n)
    at = core if partial else m.H("LEAF", core, n["asset_id"], n["value"])
    ct = m.encrypt("ENC_CORE" if partial else "ENC", cek, at, m.head(n, nk_x) + list(memo))
    out = {"core" if partial else "leaf": hexw(at), "eph_x": hexw(smul(s, G)[0]), "ct": [hexw(c) for c in ct]}
    if pay is not None:
        out["tag"] = hexw(pay["view"][0])
        out["cek_wrap"] = hexw((cek + m.H("WRAP", smul(s, pay["view"])[0])) % R)
    return out


def record(name, template, n, u, nk_x=None, rule=None, pay=None, memo=None, k=K, k_eighth=None, **extra):
    assert 0 <= u < W252
    inputs = dict(note=[hexw(n[f] % R) for f in NOTE_FIELDS], k=point(k),
                  k_eighth=point(eighth(k) if k_eighth is None else k_eighth))
    if pay is None:
        inputs["nk_x"] = hexw(nk_x)
        if rule is not None:
            inputs["rule"] = hexw(rule)
    else:
        nk_x = pay["nk_x"]
        inputs.update(payee_is_account=pay["is_account"], payee_ak=point(pay["ak"]),
                      payee_ak_eighth=point(pay["ak_eighth"]), payee_handle=hexw(pay["handle"]),
                      payee_nk_x=hexw(pay["nk_x"]), payee_owner_tag=hexw(pay["owner_tag"]),
                      payee_view=point(pay["view"]), payee_view_eighth=point(pay["view_eighth"]),
                      memo=[hexw(x) for x in memo])
    return dict(name=name, template=template, **extra, eph_word=hexw(u), inputs=inputs,
                outputs=formulas(template, n, u, k, nk_x, pay, memo or ()))


cases, refused = [], []
U1 = word_of(w.eph1)
U2 = word_of(w.eph2)
NKX = w.NK[0]

# ---- honest: the model's own deposit, rule deposit, posting and transfer, word for word
dep_in, dep_pub, _ = m.deposit(w)
c = record("the model's deposit note", "MintSelf", dep_in["note"], U1, NKX)
assert [c["outputs"]["leaf"], c["outputs"]["eph_x"], *c["outputs"]["ct"]] == [hexw(x) for x in dep_pub[3:5] + dep_pub[7:12]]
assert c["outputs"]["leaf"] == hexw(w.minted(dep_in["note"], w.eph1, NKX)[0])
cases.append(c)

rd_in, rd_pub, _ = m.rule_deposit(w)
RULE = rd_in["note"]["conditions_hash"]
assert RULE == m.H("RULE", 1, *rd_in["rule_words"]) and RULE != 0
c = record("the model's rule deposit note", "MintSelfUnderRule", rd_in["note"], U1, NKX, rule=RULE)
assert [c["outputs"]["leaf"], c["outputs"]["eph_x"], *c["outputs"]["ct"]] == [hexw(x) for x in rd_pub[3:5] + rd_pub[7:12]]
cases.append(c)

po_in, po_pub, _ = m.posting(w)
c = record("the model's posting note", "MintPartial", po_in["note"], U1, NKX)
assert [c["outputs"]["core"], c["outputs"]["eph_x"], *c["outputs"]["ct"]] == [hexw(x) for x in po_pub[3:10]]
cases.append(c)

tr_in, tr_pub, _ = m.transfer(w)
PAY = payee()
assert payee_owner(PAY) == tr_in["payment_note"]["owner"]
c = record("the model's transfer payment", "MintPayment2", tr_in["payment_note"], U1, pay=PAY, memo=w.memo)
assert [c["outputs"][f] for f in ("leaf", "eph_x", "tag", "cek_wrap")] + c["outputs"]["ct"] == [hexw(x) for x in tr_pub[8:19]]
cases.append(c)
c = record("the model's transfer change", "MintSelf", tr_in["change_note"], U2, NKX)
assert [c["outputs"]["leaf"], c["outputs"]["eph_x"], *c["outputs"]["ct"]] == [hexw(x) for x in tr_pub[19:26]]
cases.append(c)

# ---- honest: edge words
U_ONE = N - (1 << 251)            # the scalar 1
U_MINUS_ONE = N - (1 << 251) - 2  # the scalar n - 1
U_ZERO = N - OFFSET               # the scalar 0 mod n: refused
U_SMALL = 0x5678                  # has the second word U_SMALL + n
U_TOP = W252 - 1                  # has the second word U_TOP - n
assert (OFFSET + U_ONE) % N == 1 and (OFFSET + U_MINUS_ONE) % N == N - 1 and (OFFSET + U_ZERO) % N == 0
assert 0 < U_ZERO < W252 and U_ZERO + N >= W252, "one word only stands for 0 mod n"
assert U_SMALL + N < W252 and U_TOP - N > 0

for name, kw in [
    ("value 0", dict(value=0)),
    ("value 1", dict(value=1)),
    ("value 2^128 - 1", dict(value=B128 - 1)),
    ("note_type 1", dict(note_type=1)),
    ("asset, owner and parents r - 1, nk_x r - 1", dict(asset=R - 1, owner=R - 1, parents=R - 1, nk_x=R - 1)),
    ("asset 0, owner 1, parents 2^64, nk_x 0", dict(asset=0, owner=1, parents=B64, nk_x=0)),
]:
    nk_x = kw.pop("nk_x", NKX)
    cases.append(record("self: " + name, "MintSelf", note(U1, **kw), U1, nk_x))

for name, u in [("word 0", 0), ("word 2^252 - 1", U_TOP), ("scalar 1", U_ONE), ("scalar n - 1", U_MINUS_ONE),
                ("word 0x5678", U_SMALL)]:
    cases.append(record("self: " + name, "MintSelf", note(u), u, NKX))
assert cases[-3]["outputs"]["eph_x"] == cases[-2]["outputs"]["eph_x"] == hexw(G[0]), "scalars 1 and n - 1 give G.x"


def alias(base, u_other, name):
    """The same case under the scalar's other word: equal note, equal outputs."""
    other = json.loads(json.dumps(base))
    other["name"] = name
    other["eph_word"] = hexw(u_other)
    other["alias_of"] = base["name"]
    return other


by_name = lambda name: next(c for c in cases if c["name"] == name)
for base, u_other, u in [("self: word 0x5678", U_SMALL + N, U_SMALL), ("self: word 2^252 - 1", U_TOP - N, U_TOP)]:
    b = by_name(base)
    n = dict(zip(NOTE_FIELDS, (int(x, 16) for x in b["inputs"]["note"])))
    assert record("x", "MintSelf", n, u_other, NKX)["outputs"] == b["outputs"], "u and u + n give equal words"
    cases.append(alias(b, u_other, base + ", second word of the same scalar"))

for name, rule in [("rule 1", 1), ("rule r - 1", R - 1)]:
    cases.append(record("ruled: " + name, "MintSelfUnderRule", note(U2, rule=rule), U2, NKX, rule=rule))
cases.append(record("ruled: note_type 1, value 2^128 - 1", "MintSelfUnderRule",
                    note(U2, rule=RULE, note_type=1, value=B128 - 1), U2, NKX, rule=RULE))

for name, kw, u in [("note_type 1, parents r - 1", dict(note_type=1, parents=R - 1), U2), ("word 0", {}, 0),
                    ("word 0x5678", {}, U_SMALL)]:
    cases.append(record("partial: " + name, "MintPartial", note(u, asset=0, value=0, **kw), u, NKX))
b = by_name("partial: word 0x5678")
cases.append(alias(b, U_SMALL + N, "partial: word 0x5678, second word of the same scalar"))

PAY_ACCOUNT = payee(account=True)
pay_note = lambda u, p, **kw: note(u, owner=payee_owner(p), parents=B64, **kw)
for name, u, p, memo, kw in [
    ("key payee, random memo", U2, PAY, w.memo, {}),
    ("account payee, ak (0, 0)", U1, PAY_ACCOUNT, w.memo, {}),
    ("account payee, ak off the curve", U1, payee(account=True, ak=(5, 7)), w.memo, {}),
    ("key payee, unused handle r - 1", U1, payee(handle=R - 1), w.memo, {}),
    ("memo 0, 0", U1, PAY, [0, 0], {}),
    ("memo r - 1, r - 1", U1, PAY, [R - 1, R - 1], {}),
    ("value 0", U1, PAY, w.memo, dict(value=0)),
    ("value 2^128 - 1, note_type 1", U1, PAY, w.memo, dict(value=B128 - 1, note_type=1)),
    ("word 0", 0, PAY, w.memo, {}),
    ("word 2^252 - 1", U_TOP, PAY, w.memo, {}),
    ("scalar 1", U_ONE, PAY, w.memo, {}),
    ("word 0x5678", U_SMALL, PAY, w.memo, {}),
]:
    with_memo = record("payment: " + name, "MintPayment2", pay_note(u, p, **kw), u, pay=p, memo=memo)
    bare = record("payment without memo: " + name, "MintPayment0", pay_note(u, p, **kw), u, pay=p, memo=[])
    assert bare["outputs"]["ct"] == with_memo["outputs"]["ct"][:5], "a memo only appends words"
    cases += [with_memo] + ([] if name.startswith("memo") else [bare])
assert by_name("payment: account payee, ak (0, 0)")["outputs"] == by_name("payment: account payee, ak off the curve")["outputs"]
for t in ("payment", "payment without memo"):
    b = by_name(t + ": word 0x5678")
    cases.append(alias(b, U_SMALL + N, t + ": word 0x5678, second word of the same scalar"))
    b = by_name(t + ": word 2^252 - 1")
    cases.append(alias(b, U_TOP - N, t + ": word 2^252 - 1, second word of the same scalar"))

# ---- refused: one broken check each; `fault` names the planted fault that lets it through
T8 = m.small_order_point(rng)
T4, T2 = smul(2, T8), smul(4, T8)
assert smul(8, T8) == m.IDENTITY and smul(4, T8) != m.IDENTITY and T2 == (R - 1, 0) and smul(2, T4) == T2
OFF_CURVE = (w.pview[0], (w.pview[1] + 1) % R)
assert not m.on_curve(m.CV, m.swap(OFF_CURVE))
OLD_KEY = smul(rng.randrange(1, N), G)

TEMPLATES = ("MintSelf", "MintSelfUnderRule", "MintPartial", "MintPayment0", "MintPayment2")


def base_note(template, u=U1, **over):
    """An honest note for the template, then the overrides that break it."""
    if template == "MintPartial":
        kw = dict(asset=0, value=0)
    elif template.startswith("MintPayment"):
        kw = dict(owner=payee_owner(PAY), parents=B64)
    elif template == "MintSelfUnderRule":
        kw = dict(rule=RULE)
    else:
        kw = {}
    psi = over.pop("psi", None)
    kw.update(over)
    n = note(u, **kw)
    if psi is not None:
        n["psi"] = psi
    return n


for t in TEMPLATES:
    args = {}
    if t.startswith("MintPayment"):
        args = dict(pay=PAY, memo=w.memo if t == "MintPayment2" else [])
    elif t == "MintSelfUnderRule":
        args = dict(rule=RULE)
    cases.append(record("base: " + t, t, base_note(t), U1, NKX, **args))


def refuse(name, fault, template, n, u=U1, pay=None, k=K, k_eighth=None, rule=None, known=True):
    args = {}
    if template.startswith("MintPayment"):
        args = dict(pay=PAY if pay is None else pay, memo=w.memo if template == "MintPayment2" else [])
    elif template == "MintSelfUnderRule":
        args = dict(rule=RULE if rule is None else rule)
    r = record(f"{template}: {name}", template, n, u, NKX, k=k, k_eighth=k_eighth, fault=fault, **args)
    if not known:
        del r["outputs"]
    refused.append(r)


for t in TEMPLATES:
    for other in (NOTE_VERSION - 1, NOTE_VERSION + 1, 0):
        refuse(f"note_version {other}", "mint-version", t, base_note(t, note_version=other))
    refuse("note_type 2", "mint-type", t, base_note(t, note_type=2))
    refuse("note_type r - 1", "mint-type", t, base_note(t, note_type=R - 1))
    if t != "MintSelfUnderRule":
        refuse("a rule on a plain mint", "mint-rule", t, base_note(t, rule=RULE))
        refuse("conditions_hash 1", "mint-rule", t, base_note(t, rule=1))
    refuse("stale c_mint_x", "mint-cmint", t, base_note(t, c_mint_x=OLD_KEY[0]))
    refuse("c_mint_x is k's other word", "mint-cmint", t, base_note(t, c_mint_x=K[1]))
    refuse("psi from another ephemeral", "mint-psi", t, base_note(t, psi=psi_of(U2)))
    refuse("psi is the bare cek", "mint-psi", t, base_note(t, psi=smul(OFFSET + U1, K)[0]))
    refuse("the ephemeral word of the scalar 0 mod n", "mint-eph-identity", t, base_note(t, u=U_ZERO), u=U_ZERO)
    if t != "MintPartial":
        refuse("value 2^128", "mint-value-range", t, base_note(t, value=B128))
        refuse("value r - 1", "mint-value-range", t, base_note(t, value=R - 1))
z = [r for r in refused if r["fault"] == "mint-eph-identity"]
assert len(z) == 5 and all(r["outputs"]["eph_x"] == "0x1" for r in z), "0 mod n gives the identity, x = 1"
assert all(r["inputs"]["note"][6] == hexw(m.H("PSI", 1)) for r in z), "and the constant cek 1"

for t in ("MintSelf", "MintSelfUnderRule", "MintPartial"):
    refuse("owner 0", "mint-owner", t, base_note(t, owner=0))

refuse("rule 0 and conditions_hash 0", "rule-nonzero", "MintSelfUnderRule", base_note("MintSelf"), rule=0)
refuse("conditions_hash 0 under a rule", "mint-rule", "MintSelfUnderRule", base_note("MintSelf"))
refuse("conditions_hash is another rule", "mint-rule", "MintSelfUnderRule", base_note("MintSelf", rule=RULE + 1))

refuse("asset_id 5", "partial-asset", "MintPartial", base_note("MintPartial", asset=5))
refuse("value 5", "partial-value", "MintPartial", base_note("MintPartial", value=5))
refuse("value 2^128", "partial-value", "MintPartial", base_note("MintPartial", value=B128))

OTHER_AK = smul(rng.randrange(1, N), G)
for t in ("MintPayment0", "MintPayment2"):
    refuse("owner of another authority key", "payment-owner", t,
           base_note(t, owner=m.H("OWNER", OTHER_AK[0], PAY["nk_x"], PAY["owner_tag"])))
    refuse("owner with another nullifier key", "payment-owner", t,
           base_note(t, owner=m.H("OWNER", PAY["ak"][0], NKX, PAY["owner_tag"])))
    refuse("owner with another owner tag", "payment-owner", t,
           base_note(t, owner=m.H("OWNER", PAY["ak"][0], PAY["nk_x"], PAY["owner_tag"] + 1)))
    refuse("account owner paid as a key address", "payment-owner", t, base_note(t, owner=payee_owner(PAY_ACCOUNT)))
    refuse("key owner paid as an account address", "payment-owner", t, base_note(t), pay=PAY_ACCOUNT)
    for name, parents in [("parents 0", 0), ("parents 4", 4), ("parents 2^64 + 1", B64 + 1), ("parents 2^32", 1 << 32)]:
        refuse(name, "payment-parents", t, base_note(t, parents=parents))
    for order, torsion in [(2, T2), (4, T4), (8, T8)]:
        mixed = m.padd(w.pview, torsion)
        assert smul(N, mixed) != m.IDENTITY and m.on_curve(m.CV, m.swap(mixed))
        refuse(f"payee_view plus a point of order {order}", "payment-view-subgroup", t, base_note(t),
               pay=payee(view=mixed, view_eighth=eighth(w.pview)))
        # with the view check bypassed the witness generator completes a witness for order 4, not for 2 or 8
        refuse(f"payee_view of order {order}", "payment-view-subgroup" if order == 4 else None, t, base_note(t),
               pay=payee(view=torsion, view_eighth=eighth(w.pview)), known=False)
        mixed_ak = m.padd(w.pak, torsion)
        p = payee(ak=mixed_ak, ak_eighth=eighth(w.pak))
        refuse(f"payee_ak plus a point of order {order}", "payment-address-check", t,
               base_note(t, owner=payee_owner(p)), pay=p)
        p = payee(ak=torsion, ak_eighth=torsion)
        refuse(f"payee_ak of order {order}", "payment-address-check", t, base_note(t, owner=payee_owner(p)), pay=p)
    refuse("payee_view the identity", None, t, base_note(t),
           pay=payee(view=m.IDENTITY, view_eighth=m.IDENTITY), known=False)
    refuse("payee_view off the curve", "payment-view-subgroup", t, base_note(t),
           pay=payee(view=OFF_CURVE, view_eighth=eighth(w.pview)), known=False)
    refuse("payee_view checked against the eighth of another key", None, t, base_note(t),
           pay=payee(view_eighth=eighth(w.pak)), known=False)
    p = payee(ak=(w.pak[0], (w.pak[1] + 1) % R))
    assert payee_owner(p) == payee_owner(PAY) and not m.on_curve(m.CV, m.swap(p["ak"]))
    refuse("payee_ak with another y, off the curve", "payment-address-check", t, base_note(t), pay=p)
    p = payee(ak=m.IDENTITY, ak_eighth=m.IDENTITY)
    refuse("payee_ak the identity", "payment-address-check", t, base_note(t, owner=payee_owner(p)), pay=p)
    p = payee(ak=OFF_CURVE, ak_eighth=eighth(w.pak))
    refuse("payee_ak off the curve", "payment-address-check", t, base_note(t, owner=payee_owner(p)), pay=p)
    refuse("payee_owner_tag 0", None, t, base_note(t, owner=m.H("OWNER", PAY["ak"][0], PAY["nk_x"], 0)),
           pay=payee(owner_tag=0), known=False)

# the templates take k as checked: a main that skips the key check mints under a key outside the subgroup
for order, torsion in [(2, T2), (4, T4), (8, T8)]:
    mixed = m.padd(K, torsion)
    assert smul(N, mixed) != m.IDENTITY and m.on_curve(m.CV, m.swap(mixed)) and smul(8, eighth(K)) != mixed
    refuse(f"compliance key plus a point of order {order}", "mint-key-subgroup", "MintSelf", note(U1, key=mixed),
           k=mixed, k_eighth=eighth(K))

faults = sorted({r["fault"] for r in refused if r["fault"]})
line = lambda records: "[\n" + ",\n".join("  " + json.dumps(r) for r in records) + "\n ]"
head = dict(source="howl_model.py note, head, encrypt, smul; World seed %d" % SEED, r=hexw(R), n=hexw(N), faults=faults,
            core_state=[[hexw(x) for x in row] for row in core_state(m)])
with open(sys.argv[2], "w") as out:
    out.write("{\n" + "".join(f" {json.dumps(k)}: {json.dumps(v)},\n" for k, v in head.items()))
    out.write(f' "cases": {line(cases)},\n "refused": {line(refused)}\n}}\n')
print(f"wrote {sys.argv[2]}: {len(cases)} cases, {len(refused)} refused, faults {', '.join(faults)}")
