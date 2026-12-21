# SPDX-License-Identifier: Apache-2.0
"""Writes test/vectors/keystore.json: keystore.circom's expected hashes, computed by the second opinion's Python model.

Usage: python3 scripts/gen_keystore_vectors.py <path to howl-bls-migration-plan> <output json>
"""
import json
import os
import random
import sys

if len(sys.argv) != 3:
    sys.exit("usage: gen_keystore_vectors.py <howl-bls-migration-plan> <out.json>")
sys.path.insert(0, os.path.join(os.path.abspath(sys.argv[1]), "scripts"))
import howl_model as hm  # noqa: E402

R = hm.R
assert R == 0x73EDA753299D7D483339D80809A1D80553BDA402FFFE5BFEFFFFFFFF00000001
assert hm.H("PSI", 7) == 0x5E969D26914A3AEFA4B31427F9A26AFDA0CC8BD7F469F35BA080E41F6B349AFF
assert [hm.TAGS[t] for t in ("KS_ACCOUNT", "KS_KEY", "KS_RECOVERY", "KS_LEAF")] == [
    0xD926B887A7DEEE12, 0xF84BEE3BAE687162, 0x8661E8681E71AF35, 0x37B307F3A336D4D7]

rng = random.Random(20261223)
rand = lambda: rng.randrange(R)
hx = lambda v: hex(v % R)
hxs = lambda vs: [hx(v) for v in vs]

world = hm.World(account=True)
world_leaf = [world.keystore["leaf"][k] for k in hm.KS_FIELDS]
assert hm.ks_root(hm.ks_leaf(world.keystore["leaf"]), world.slot, world.ks_path) == world.ks_root

accounts = [dict(slot=hx(s), acc_secret=hx(a), out=hx(hm.H("KS_ACCOUNT", s, a)))
            for s, a in ((0, 0), (1, 2), (2, 1), ((1 << hm.KS_TREE) - 1, R - 1), (world.slot, world.secret))]
assert accounts[-1]["out"] == hx(world.acct_id)

keys = [dict(account_id=hx(a), key=hxs(k), spend=hx(hm.H("KS_KEY", a, *k)), recovery=hx(hm.H("KS_RECOVERY", a, *k)))
        for a, k in ((0, (0, 0)), (0, hm.IDENTITY), (R - 1, (R - 1, R - 1)), (1, (2, 3)), (1, (3, 2)),
                     (world.acct_id, world.AK), (rand(), (rand(), rand())))]
assert keys[5]["spend"] == hx(world.key_commit(world.AK)) == hx(world_leaf[2])
assert keys[5]["recovery"] == hx(world.recovery_commit(world.AK))

leaves = [dict(leaf=hxs(l), out=hx(hm.ks_leaf(dict(zip(hm.KS_FIELDS, l)))))
          for l in ([0] * 6, [1, 2, 3, 4, 5, 6], [6, 5, 4, 3, 2, 1], [R - 1] * 5 + [hm.B64 - 1], world_leaf,
                    [rand() for _ in range(5)] + [world.now + hm.ROTATION_DELAY])]

out = dict(source="howl_model.py (seed 20261221 world, 20261223 extras)", accounts=accounts, keys=keys, leaves=leaves)
os.makedirs(os.path.dirname(os.path.abspath(sys.argv[2])), exist_ok=True)
with open(sys.argv[2], "w") as f:
    json.dump(out, f, indent=1)
    f.write("\n")
