# SPDX-License-Identifier: Apache-2.0
"""Writes test/vectors/split.json: split witnesses that break exactly one rule each, signed and hashed as a cheater would,
and one honest witness whose scalar words have a second form. Computed by the second opinion's Python model.

Usage: python3 scripts/gen_split_vectors.py <path to howl-bls-migration-plan> <output json>
"""
import json
import os
import sys

if len(sys.argv) != 3:
    sys.exit("usage: gen_split_vectors.py <howl-bls-migration-plan> <out.json>")
sys.path.insert(0, os.path.join(os.path.abspath(sys.argv[1]), "scripts"))
import circom_vectors as cv  # noqa: E402
import howl_model as hm  # noqa: E402

R, N, H = hm.R, hm.N, hm.H
SEED = 20261221
INDEX = 4
assert hm.TAGS["MSG_SPLIT"] == 0xCA3AE47EF40F9257


def world(seed=SEED, account=False):
    """Scalars are the integers 2^251 + 1 + u the circuit multiplies by: off the subgroup, s and s + n differ."""
    w = hm.World(seed=seed, account=account, policy="subgroup", rule="circom")
    w.nk, w.eph1, w.eph2 = (hm.OFFSET + hm.scalar_word(s) for s in (w.nk, w.eph1, w.eph2))
    return w


def build(w, key=None, c_mint=None, note_in=None, out_1=None, out_2=None, sk=None, shift=0, shared_x=None,
          signed_params=None, flag=None):
    """The model's split with parts replaced: key mints the outputs, c_mint opens the input, sk signs, shift moves
    the published and signed nullifier and puts it in hook_root, the word no constraint reads, shared_x replaces the
    shared secret the nullifier is hashed from, signed_params the bound_params_hash word of the signed message, flag the free word hook_root."""
    key, c_mint = key or w.C, c_mint or w.C
    n = hm.note(w.asset, 1000, w.owner, w.psi_in, 0, w.C[0])
    n.update(note_in or {})
    path = [H("LEAF", 7, 7, 7)] + w.upper
    nullifier = (w.nullifier(w.nk, c_mint, n["psi"], INDEX) + shift) % R
    if shared_x is not None:
        nullifier = H("NF", shared_x, n["psi"], INDEX)
    outs = []
    for value, blind, eph, change in ((300, 5, w.eph1, out_1), (700, 6, w.eph2, out_2)):
        cek = hm.smul(eph, key)[0]
        o = hm.note(w.asset, value, w.owner_with(blind), H("PSI", cek), INDEX, key[0])
        o.update(change or {})
        at = hm.leaf(o)
        outs.append((o, [at, hm.smul(eph, hm.G)[0], *hm.encrypt("ENC", cek, at, hm.head(o, w.NK[0]))]))
    (a, words_a), (b, words_b) = outs
    sig_r, sig_z = w.sign(H("MSG_SPLIT", nullifier, words_a[0], words_b[0],
                            w.bph if signed_params is None else signed_params), sk)
    prefix = dict(hm._prefix(w), compliance_pubkey_x=key[0], compliance_pubkey_y=key[1])
    if shift:
        prefix["hook_root"] = nullifier
    if flag is not None:
        prefix["hook_root"] = flag
    inputs = dict(prefix, note_in=n, ak=w.AK, nk=w.nk, owner_tag=w.tag, keystore=w.keystore, c_mint=c_mint,
                  index_in=INDEX, path_in=path, sig_r=sig_r, sig_z=sig_z, note_out_1=a, eph_1=w.eph1, blind_1=5,
                  note_out_2=b, eph_2=w.eph2, blind_2=6)
    root = hm.note_root(hm.leaf(n), INDEX, path)
    return inputs, [*prefix.values(), nullifier, root, *words_a, *words_b]


for account in (False, True):
    assert build(world(account=account)) == hm.split(world(account=account))[:2]


def record(w, inputs, public, **extra):
    return cv.record("split", "account" if w.account else "key", SEED, inputs, inputs, public, **extra)


def forged(fault, prepare=lambda w: {}, account=False):
    w = world(account=account)
    return record(w, *build(w, **prepare(w)), fault=fault)


def same_cek(w):
    w.eph2 = hm.OFFSET + hm.scalar_word(-w.eph1)
    assert w.eph2 != w.eph1 and w.psi(w.eph2) == w.psi(w.eph1)
    return {}


stranger = lambda w: H("OWNER", w.pak[0], w.pnk[0], w.ptag)
cases = dict(
    compliance_key=forged("the compliance key plus a point of order 8",
                          lambda w: dict(key=hm.padd(w.C, hm.small_order_point(w.rng)))),
    foreign_note=forged("an input note that belongs to someone else", lambda w: dict(note_in=dict(owner=stranger(w)))),
    ruled_note=forged("an input note under a rule",
                      lambda w: dict(note_in=dict(conditions_hash=H("RULE", 1, 0, 3600, 0, 0, 0, 0, 0, 0)))),
    second_nullifier=forged("another c_mint for the same note", lambda w: dict(c_mint=w.pview)),
    torsion_nullifier=forged("c_mint plus a point of order 8, its x in the note",
                             lambda w: (lambda c: dict(c_mint=c, note_in=dict(c_mint_x=c[0])))(
                                 hm.padd(w.C, hm.small_order_point(w.rng)))),
    free_nullifier=forged("a nullifier the note does not have", lambda w: dict(shift=1)),
    asset_1=forged("output 1 of another asset", lambda w: dict(out_1=dict(asset_id=w.want))),
    asset_2=forged("output 2 of another asset", lambda w: dict(out_2=dict(asset_id=w.want))),
    same_cek=forged("eph_2 = n - eph_1, so both outputs share one key stream", same_cek),
    owner_1=forged("output 1 to someone else", lambda w: dict(out_1=dict(owner=stranger(w)))),
    owner_2=forged("output 2 to someone else", lambda w: dict(out_2=dict(owner=stranger(w)))),
    account_owner_1=forged("output 1 of an account to someone else", lambda w: dict(out_1=dict(owner=stranger(w))), True),
    parents_1=forged("output 1 with another parent", lambda w: dict(out_1=dict(parents=INDEX + 1))),
    parents_2=forged("output 2 with another parent", lambda w: dict(out_2=dict(parents=0))),
    amount=forged("outputs worth one more than the input", lambda w: dict(out_1=dict(value=301))),
    negative_amount=forged("output 1 worth 1000 - 5000 mod r", lambda w: dict(out_1=dict(value=-4000 % R),
                                                                             out_2=dict(value=5000))),
    signature=forged("signed by another key", lambda w: dict(sk=w.csk)),
    detached_nullifier=forged("a nullifier hashed from the word 7 in place of the shared secret",
                              lambda w: dict(shared_x=7, flag=7)),
    unsigned_params=forged("a signature that does not cover bound_params_hash", lambda w: dict(signed_params=0, flag=7)),
)


def aliased():
    """Honest, with nk, both ephemeral scalars and sig_z in the range where the word u + n also fits."""
    for seed in range(SEED, SEED + 400):
        w = world(seed)
        w.eph1, w.eph2 = cv.small_word_scalar(0x5678), cv.small_word_scalar(0x9ABC)
        cv.set_nk(w, cv.small_word_scalar(0x1234))
        inputs, public = build(w)
        if hm.other_word(inputs["sig_z"]) is not None:
            alt = {f"{k}_bits": hm.bits252(hm.other_word(inputs[k])) for k in ("nk", "eph_1", "eph_2", "sig_z")}
            return dict(record(w, inputs, public, circom_alt=alt), seed=seed)
    raise AssertionError("no seed with an aliasable signature word")


out = dict(source="howl_model.py", cases=cases, aliased=aliased())
os.makedirs(os.path.dirname(os.path.abspath(sys.argv[2])), exist_ok=True)
with open(sys.argv[2], "w") as f:
    json.dump(out, f)
    f.write("\n")
