# SPDX-License-Identifier: Apache-2.0
"""Writes test/vectors/note.json: note.circom's expected values, computed by the second opinion's Python model.

Usage: python3 scripts/gen_note_vectors.py <path to howl-bls-migration-plan> <output json>
"""
import json
import os
import random
import sys

if len(sys.argv) != 3:
    sys.exit("usage: gen_note_vectors.py <howl-bls-migration-plan> <out.json>")
sys.path.insert(0, os.path.join(os.path.abspath(sys.argv[1]), "scripts"))
import howl_model as hm  # noqa: E402
from edcurves import on_curve  # noqa: E402
from gen_core_model import NOTE_VERSION  # noqa: E402

R, N = hm.R, hm.N
assert R == 0x73EDA753299D7D483339D80809A1D80553BDA402FFFE5BFEFFFFFFFF00000001
assert N == 0x0E7DB4EA6533AFA906673B0101343B00A6682093CCC81082D0970E5ED6F72CB7
assert hm.H("PSI", 7) == 0x5E969D26914A3AEFA4B31427F9A26AFDA0CC8BD7F469F35BA080E41F6B349AFF
assert hm.H("CORE", 1, 2, 3, 4, 5, 6, 7) == 0x0061CCA4F9523CA4E8756E6FE03EA5ADD5CE1B9AD0780EA5A6E8F2DAE978F863
assert hm.H("OWNER", 1, 2, 3) == 0x3BE55BC8F3E3C8498AC5BCCC3600B7303C9DDCDF8A13991960FF6B7D9E194A8A
assert hm.TAGS["CORE"] == 0xA9D4F7B128B7A98A and hm.TAGS["OWNER_ACCOUNT"] == 0x1872FFB67DC742D1

rng = random.Random(20261222)
rand = lambda: rng.randrange(R)
on = lambda p: on_curve(hm.CV, hm.swap(p))
hx = lambda v: hex(v % R)
pt = lambda p: [hx(p[0]), hx(p[1])]
KEYS = ("note_version", "asset_id", "note_type", "conditions_hash", "value", "owner", "psi", "parents", "c_mint_x")


def note_case(label, nk_x, **fields):
    n = dict(zip(KEYS, (rand() for _ in KEYS)))
    n.update(fields)
    core = hm.core(n)
    return dict(label=label, note=[hx(n[k]) for k in KEYS], nk_x=hx(nk_x), core=hx(core),
                leaf=hx(hm.H("LEAF", core, n["asset_id"], n["value"])), head=[hx(w) for w in hm.head(n, nk_x)])


notes = [
    note_case("value 0, parents 0", rand(), note_version=NOTE_VERSION, note_type=0, value=0, parents=0,
              asset_id=0x1234),
    note_case("value 2^128 - 1, parents 2^64, asset 2^232 - 1, group", rand(), note_version=NOTE_VERSION, note_type=1,
              value=hm.B128 - 1, parents=hm.B64, asset_id=(1 << 232) - 1),
    note_case("value 2^128 - 1, parents 2^64, asset 2^232 - 1, single", R - 1, note_version=NOTE_VERSION,
              note_type=0,
              value=hm.B128 - 1, parents=hm.B64, asset_id=(1 << 232) - 1, owner=R - 1, psi=R - 1, c_mint_x=R - 1),
    note_case("all zero", 0, note_version=0, note_type=0, value=0, parents=0, asset_id=0, conditions_hash=0,
              owner=0, psi=0, c_mint_x=0),
    note_case("join parents", rand(), note_version=NOTE_VERSION, note_type=0, value=1, parents=5 + 9 * hm.B32,
              asset_id=1),
    note_case("field words", rand()),
]

handles = [dict(account_id=hx(a), blind=hx(b), out=hx(hm.H("HANDLE", a, b)))
           for a, b in ((0, 0), (R - 1, R - 1), (rand(), rand()))]
account_owners = [dict(handle=hx(h), nk_x=hx(x), owner_tag=hx(t), out=hx(hm.H("OWNER_ACCOUNT", h, x, t)))
                  for h, x, t in ((0, 0, 1), (R - 1, R - 1, R - 1), (rand(), rand(), rand()))]

key_world, acct_world = hm.World(account=False), hm.World(account=True)
ak = key_world.AK
assert key_world.owner == hm.H("OWNER", ak[0], key_world.NK[0], key_world.tag)
assert hm.smul(8, hm.eighth(ak)) == ak and on(ak)
acct_handle = hm.H("HANDLE", acct_world.acct_id, acct_world.blind)
assert acct_world.owner == hm.H("OWNER_ACCOUNT", acct_handle, acct_world.NK[0], acct_world.tag)
key_owner = dict(label="key owner (model world)", is_account="0x0", ak=pt(ak), ak_eighth=pt(hm.eighth(ak)),
                 handle=hx(rand()), nk_x=hx(key_world.NK[0]), owner_tag=hx(key_world.tag), owner=hx(key_world.owner))
key_owner_tag_max = dict(key_owner, label="key owner, owner_tag r - 1, nk_x 0", nk_x="0x0", owner_tag=hx(R - 1),
                         owner=hx(hm.H("OWNER", ak[0], 0, R - 1)))
account_owner = dict(label="account owner (model world)", is_account="0x1", ak=["0x0", "0x0"],
                     ak_eighth=pt(hm.IDENTITY), handle=hx(acct_handle), nk_x=hx(acct_world.NK[0]),
                     owner_tag=hx(acct_world.tag), owner=hx(acct_world.owner))
x, nk_x, tag = ak[0], rand(), rand()
same_words = dict(key=dict(key_owner, label="key kind on shared words", nk_x=hx(nk_x), owner_tag=hx(tag),
                           owner=hx(hm.H("OWNER", x, nk_x, tag))),
                  account=dict(label="account kind on shared words", is_account="0x1", ak=pt(ak),
                               ak_eighth=pt(hm.IDENTITY), handle=hx(x), nk_x=hx(nk_x), owner_tag=hx(tag),
                               owner=hx(hm.H("OWNER_ACCOUNT", x, nk_x, tag))))
assert same_words["key"]["owner"] != same_words["account"]["owner"]

T2 = (R - 1, 0)
T4 = (0, hm.sqrt(R - 1))
T8 = hm.small_order_point(rng)
assert all(on(p) for p in (T2, T4, T8))
assert hm.smul(2, T2) == hm.IDENTITY and hm.smul(2, T4) == T2 and hm.smul(4, T8) == T2
g_t2 = hm.padd(hm.G, T2)
inv8 = pow(8, -1, N)
off = (ak[0], (ak[1] + 1) % R)
assert not on(off)
bad_points = []
for label, p in (("off curve", off), ("identity", hm.IDENTITY), ("order 2", T2), ("order 4", T4), ("order 8", T8),
                 ("G plus an order-2 point", g_t2)):
    eighths = [hm.IDENTITY, T8, hm.eighth(ak)]
    if on(p):
        eighths.append(hm.smul(inv8, p))
    for q in eighths:
        assert on(q)
        assert label == "identity" or hm.smul(8, q) != p
    bad_points.append(dict(label=label, ak=pt(p), eighths=[pt(q) for q in eighths]))

psis = [dict(cek=hx(c), psi=hx(hm.H("PSI", c))) for c in (0, R - 1, key_world.C[0], hm.smul(key_world.eph1, key_world.C)[0])]
assert hm.H("PSI", hm.smul(key_world.eph1, key_world.C)[0]) == key_world.psi(key_world.eph1)
shared = hm.smul(key_world.nk, key_world.C)[0]
nullifiers = [dict(shared_x=hx(s), psi=hx(p), index=hx(i), out=hx(hm.H("NF", s, p, i)))
              for s, p, i in ((shared, key_world.psi_in, 0), (shared, key_world.psi_in, hm.B32 - 1),
                              (0, 0, 0), (R - 1, R - 1, R - 1))]
assert nullifiers[0]["out"] == hx(key_world.nullifier(key_world.nk, key_world.C, key_world.psi_in, 0))

out = dict(source="howl_model.py (seed 20261221 worlds, 20261222 extras)", notes=notes, handles=handles,
           account_owners=account_owners, key_owner=key_owner, key_owner_tag_max=key_owner_tag_max,
           account_owner=account_owner, same_words=same_words, bad_points=bad_points, psis=psis,
           nullifiers=nullifiers)
os.makedirs(os.path.dirname(os.path.abspath(sys.argv[2])), exist_ok=True)
with open(sys.argv[2], "w") as f:
    json.dump(out, f, indent=1)
    f.write("\n")
