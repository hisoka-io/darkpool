# SPDX-License-Identifier: Apache-2.0
"""Writes test/vectors/kage_side.json: honest Kage side witnesses for a key owner and an account owner, five seeds each.
The second opinion has no function for this statement, so it is composed here from its Python primitives (hash, notes,
trees, cipher, keys, signature), with the statement carrying the compliance key itself and the challenge as a 252-bit word.

Usage: python3 scripts/gen_kage_side_vectors.py <path to howl-bls-migration-plan> <output json>
"""
import hashlib
import json
import os
import sys

if len(sys.argv) != 3:
    sys.exit("usage: gen_kage_side_vectors.py <howl-bls-migration-plan> <out.json>")
sys.path.insert(0, os.path.join(os.path.abspath(sys.argv[1]), "scripts"))
import circom_vectors as cv  # noqa: E402
import howl_model as hm  # noqa: E402

SWAP_LEG = 0xE097B4267F60E501  # first 8 bytes of keccak256("hisoka.howl.swap.leg")
MSG_SWAP_SIDE = 0xACE46C4A768EE045  # first 8 bytes of keccak256("hisoka.howl.msg.swap.side")
SEEDS = list(range(20261221, 20261226))
HELD, GIVE, FEE, GOT = 1000, 400, 10, 50
# sha256 of the statement words other than the compliance key pair, for seed 20261221, as the work folder's
# research/vectors/kage_side.json holds them (written from the same primitives by another hand).
KNOWN = {False: "33911482c7a8daddcc3a8987ce2cc4a4cb1150d80e276984c33b64a8259e8162",
         True: "96ca08ad3e8f1ac6460d13a7eb8b28417ef82fbe4e51757a57ab97e1e884b505"}

assert hm.R == 0x73EDA753299D7D483339D80809A1D80553BDA402FFFE5BFEFFFFFFFF00000001
assert hm.H("PSI", 7) == 0x5E969D26914A3AEFA4B31427F9A26AFDA0CC8BD7F469F35BA080E41F6B349AFF
assert SWAP_LEG not in hm.TAGS.values() and MSG_SWAP_SIDE not in hm.TAGS.values() and SWAP_LEG != MSG_SWAP_SIDE


def kage_side(w, partner):
    n, index, path, nk, c_mint, nullifier, root, _ = hm._spend(w, {}, HELD)
    eph3, salt = w.rng.randrange(1, hm.N), w.rng.randrange(1, hm.R)
    change = hm.note(w.asset, HELD - GIVE - FEE, w.owner_with(5), w.psi(w.eph1), index, w.C[0])
    received = hm.note(w.want, GOT, w.owner_with(6), w.psi(w.eph2), index, w.C[0])
    fee = hm.note(w.asset, FEE, hm.H("OWNER", w.pak[0], w.pnk[0], w.ptag), w.psi(eph3), hm.B64, w.C[0])
    give_leg = hm.sponge(SWAP_LEG, [w.asset, GIVE, salt])
    want_leg = hm.sponge(SWAP_LEG, [w.want, GOT, salt])
    cek = hm.smul(eph3, w.C)[0]
    wrap = (cek + hm.H("WRAP", hm.smul(eph3, w.pview)[0])) % hm.R
    fee_words = [hm.leaf(fee), hm.smul(eph3, hm.G)[0], *hm.encrypt("ENC", cek, hm.leaf(fee), hm.head(fee, w.pnk[0]))]
    message = hm.sponge(MSG_SWAP_SIDE, [nullifier, hm.leaf(change), hm.leaf(received), hm.leaf(fee), w.pview[0], give_leg,
                                        want_leg, partner, w.bph])
    sig_r, sig_z = w.sign(message)
    inputs = dict(hm._prefix(w), partner=partner, note_in=n, ak=w.AK, nk=nk, owner_tag=w.tag, keystore=w.keystore,
                  c_mint=c_mint, index_in=index, path_in=path, sig_r=sig_r, sig_z=sig_z, give_value=GIVE, salt=salt,
                  change_note=change, change_eph=w.eph1, change_blind=5, received_note=received, received_eph=w.eph2,
                  received_blind=6, fee_note=fee, fee_eph=eph3, payee_is_account=False, payee_ak=w.pak, payee_handle=0,
                  payee_nk_x=w.pnk[0], payee_owner_tag=w.ptag, payee_view=w.pview)
    public = [*list(inputs.values())[:6], nullifier, root, give_leg, want_leg, partner, w.pview[0], wrap,
              *w.minted(change, w.eph1, w.NK[0]), *w.minted(received, w.eph2, w.NK[0]), *fee_words]
    return inputs, public


def circom_part(inputs):
    out = {k + "_bits": hm.bits252(hm.scalar_word(inputs[k])) for k in ("nk", "change_eph", "received_eph", "fee_eph")}
    key = (inputs["compliance_pubkey_x"], inputs["compliance_pubkey_y"])
    for name, p in (("compliance_pk", key), ("c_mint", inputs["c_mint"]), ("ak", inputs["ak"]),
                    ("payee_ak", inputs["payee_ak"]), ("payee_view", inputs["payee_view"])):
        q = hm.eighth(p)
        assert hm.smul(8, q) == p, f"{name} is outside the prime-order subgroup"
        out[name + "_eighth"] = cv.js(q)
    out["sig_z_bits"] = hm.bits252(hm.scalar_word(inputs["sig_z"]))
    return out


def digest(public):
    return hashlib.sha256(",".join(hex(x) for i, x in enumerate(public) if i not in (4, 5)).encode()).hexdigest()


vectors = []
for account in (False, True):
    for seed in SEEDS:
        w = hm.World(seed=seed, account=account, policy="subgroup", rule="circom")
        inputs, public = kage_side(w, 0 if seed % 2 else seed)
        assert len(public) == 34 and all(0 <= x < hm.R for x in public)
        assert (public[4], public[5]) == w.C
        if seed == SEEDS[0]:
            assert digest(public) == KNOWN[account], "the statement words moved away from the known answer"
        vectors.append(dict(circuit="kage_side", owner="account" if account else "key", seed=seed, policy="subgroup",
                            inputs=cv.js(inputs), circom=circom_part(inputs), public=[hex(x) for x in public]))

os.makedirs(os.path.dirname(os.path.abspath(sys.argv[2])), exist_ok=True)
with open(sys.argv[2], "w") as f:
    json.dump(dict(source="howl_model.py primitives, statement composed in scripts/gen_kage_side_vectors.py", vectors=vectors), f)
    f.write("\n")
print(f"{len(vectors)} vectors in {sys.argv[2]}")
