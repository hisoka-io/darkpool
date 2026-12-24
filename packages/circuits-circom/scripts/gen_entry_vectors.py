# SPDX-License-Identifier: Apache-2.0
"""Writes test/vectors/entry.json: deposit, withdraw and transfer witnesses that break exactly one rule each, hashed and
signed as a cheater would, plus honest deposit and transfer witnesses whose scalar words have a second form. Computed by
the second opinion's Python model.

Usage: python3 scripts/gen_entry_vectors.py <path to howl-bls-migration-plan> <output json>
"""
import json
import os
import sys

if len(sys.argv) != 3:
    sys.exit("usage: gen_entry_vectors.py <howl-bls-migration-plan> <out.json>")
sys.path.insert(0, os.path.join(os.path.abspath(sys.argv[1]), "scripts"))
import circom_vectors as cv  # noqa: E402
import howl_model as hm  # noqa: E402
from gen_core_model import NOTE_VERSION, mint_leaf  # noqa: E402

R, N, H = hm.R, hm.N, hm.H
SEED = 20261221
INDEX = 4
B64 = 1 << 64
assert hm.permute([0, 1, 2, 3])[0] == 0x28FF6C4EDF9768C08AE26290487E93449CC8BC155FC2FAD92A344ADCEB3ADA6D
assert hm.TAGS["MSG_WITHDRAW"] == 0x313F6ED0970287C4 and hm.TAGS["MSG_TRANSFER"] == 0x27393155388E0B0F
assert H("CORE", 1, 2, 3, 4, 5, 6, 7) == 0x0061CCA4F9523CA4E8756E6FE03EA5ADD5CE1B9AD0780EA5A6E8F2DAE978F863


def world(seed=SEED, account=False):
    return hm.World(seed=seed, account=account, policy="subgroup", rule="circom")


def word_mul(s, p):
    """[2^251 + 1 + u]p for the word u of s: the integer multiple a circuit takes, which matters off the subgroup."""
    return hm.smul(hm.OFFSET + hm.scalar_word(s), p)


def minted(n, eph, key, nk_x, extra=()):
    """(cek, [leaf, eph_x, ciphertext words]) of note n minted without a rule under the stated key."""
    cek = word_mul(eph, key)[0]
    at = mint_leaf(hm, n)
    return cek, [at, hm.smul(eph, hm.G)[0], *hm.encrypt("ENC", cek, at, hm.head(n, nk_x) + list(extra))]


def deposit(w, note=None, key=None, nk_pub=None, ak=None):
    """The model's deposit with parts replaced: key is the stated compliance key, nk_pub and ak the address keys."""
    key, nk_pub = key or w.C, nk_pub or w.NK
    inputs = hm._mint_only(w, None)
    ak = ak or inputs["ak"]
    owner = inputs["handle"] if w.account else ak[0]
    owner = H("OWNER_ACCOUNT" if w.account else "OWNER", owner, nk_pub[0], w.tag)
    n = w.note(w.asset, 1000, owner, H("PSI", word_mul(w.eph1, key)[0]), 0, key[0])
    n.update(note or {})
    inputs.update(compliance_pubkey_x=key[0], compliance_pubkey_y=key[1], note=n, ak=ak, nk_pub=nk_pub)
    _, m = minted(n, w.eph1, key, nk_pub[0])
    return inputs, [w.bph, key[0], key[1], m[0], m[1], n["value"], n["asset_id"], *m[2:]]


def opened(w, value, old, opened_with, index, shared_x=None):
    """The input half of a spend: the note, the key it is opened with, its path, nullifier and root. shared_x replaces
    the shared secret the nullifier is hashed from."""
    c_mint = opened_with or w.C
    n = w.note(w.asset, value, w.owner, w.psi_in, 0, w.C[0])
    n.update(old or {})
    path = [H("LEAF", 7, 7, 7)] + w.upper
    nullifier = H("NF", word_mul(w.nk, c_mint)[0] if shared_x is None else shared_x, n["psi"], index)
    return n, c_mint, path, nullifier, hm.note_root(hm.leaf(n), index % (1 << 32), path)


def prefix_of(w, key):
    return dict(hm._prefix(w), compliance_pubkey_x=key[0], compliance_pubkey_y=key[1])


def withdraw(w, old=None, change=None, amount=250, sk=None, key=None, opened_with=None, index=INDEX, signed=None,
             shared_x=None):
    """The model's withdraw with parts replaced: key is the stated compliance key and mints the change, the input stays
    a note of the world's key and is opened with opened_with, sk signs, signed replaces message words by position."""
    key = key or w.C
    n, c_mint, path, nullifier, root = opened(w, 1000, old, opened_with, index, shared_x)
    ch = w.note(w.asset, 750, w.owner_with(5), H("PSI", word_mul(w.eph1, key)[0]), index, key[0])
    ch.update(change or {})
    _, m = minted(ch, w.eph1, key, w.NK[0])
    message = [nullifier, m[0], amount, n["asset_id"], w.bph]
    for at, value in (signed or {}).items():
        message[at] = value
    sig_r, sig_z = w.sign(H("MSG_WITHDRAW", *message), sk)
    inputs = dict(prefix_of(w, key), recipient=0xABCDEF, withdraw_value=amount, old_note=n, ak=w.AK, nk=w.nk,
                  owner_tag=w.tag, keystore=w.keystore, c_mint=c_mint, old_note_index=index, old_note_path=path,
                  sig_r=sig_r, sig_z=sig_z, change_note=ch, change_eph=w.eph1, change_blind=5)
    return inputs, [*list(inputs.values())[:8], nullifier, root, n["asset_id"], *m]


def transfer(w, old=None, payment=None, change=None, sk=None, key=None, opened_with=None, index=INDEX, signed=None,
             shared_x=None):
    """The model's transfer with the same replaceable parts as withdraw."""
    key = key or w.C
    n, c_mint, path, nullifier, root = opened(w, 600, old, opened_with, index, shared_x)
    pay = w.note(w.asset, 250, H("OWNER", w.pak[0], w.pnk[0], w.ptag), H("PSI", word_mul(w.eph1, key)[0]), B64, key[0])
    pay.update(payment or {})
    ch = w.note(w.asset, 350, w.owner_with(5), H("PSI", word_mul(w.eph2, key)[0]), index, key[0])
    ch.update(change or {})
    cek, paid = minted(pay, w.eph1, key, w.pnk[0], w.memo)
    _, kept = minted(ch, w.eph2, key, w.NK[0])
    wrap = (cek + H("WRAP", word_mul(w.eph1, w.pview)[0])) % R
    message = [nullifier, paid[0], w.pview[0], *w.memo, kept[0], w.bph]
    for at, value in (signed or {}).items():
        message[at] = value
    sig_r, sig_z = w.sign(H("MSG_TRANSFER", *message), sk)
    inputs = dict(prefix_of(w, key), old_note=n, ak=w.AK, nk=w.nk, owner_tag=w.tag, keystore=w.keystore, c_mint=c_mint,
                  old_note_index=index, old_note_path=path, sig_r=sig_r, sig_z=sig_z, payee_is_account=False,
                  payee_ak=w.pak, payee_handle=0, payee_nk_x=w.pnk[0], payee_owner_tag=w.ptag, payee_view=w.pview,
                  payment_note=pay, payment_eph=w.eph1, memo=w.memo, change_note=ch, change_eph=w.eph2, change_blind=5)
    return inputs, [*list(inputs.values())[:6], nullifier, root, paid[0], paid[1], w.pview[0], wrap, *paid[2:], *kept]


BUILD = dict(deposit=deposit, withdraw=withdraw, transfer=transfer)
for name, build in BUILD.items():
    for account in (False, True):
        assert build(world(account=account)) == hm.CIRCUITS[name](world(account=account))[:2], name


def record(circuit, w, inputs, public, **extra):
    return cv.record(circuit, "account" if w.account else "key", SEED, inputs, inputs, public, **extra)


def forged(circuit, fault, prepare=lambda w: {}, account=False):
    w = world(account=account)
    return record(circuit, w, *BUILD[circuit](w, **prepare(w)), fault=fault)


def same_cek(w):
    w.eph2 = -w.eph1 % N
    assert w.eph2 != w.eph1 and w.psi(w.eph2) == w.psi(w.eph1)
    return {}


stranger = lambda w: H("OWNER", w.pak[0], w.pnk[0], w.ptag)
mixed = lambda w, p: hm.padd(p, hm.small_order_point(w.rng))
ruled = H("RULE", 1, 0, 3600, 0, 0, 0, 0, 0, 0)
D, W, T = "deposit", "withdraw", "transfer"
PARAMS_AT = {W: 4, T: 6}
CHANGE_AT = {W: 1, T: 5}
WIDE = (1 << 128) - 1


def wide_time_word(w):
    w.time_word += 1 << 128
    return {}


def wide_slot(w):
    w.keystore = dict(w.keystore, slot=1 << 20)
    return {}


def wide_eta(w):
    w.keystore = dict(w.keystore, leaf=dict(w.keystore["leaf"], pending_eta=1 << 64))
    return {}


def torsion(w):
    """A second nullifier needs a multiple that keeps the order-8 part: the integer the circuit multiplies by is not 0 mod 8."""
    c_mint = mixed(w, w.C)
    assert word_mul(w.nk, c_mint)[0] != word_mul(w.nk, w.C)[0]
    return dict(opened_with=c_mint, old=dict(c_mint_x=c_mint[0]))

deposit_cases = dict(
    compliance_key=forged(D, "the compliance key plus a point of order 8", lambda w: dict(key=mixed(w, w.C))),
    owner=forged(D, "a note that belongs to someone else", lambda w: dict(note=dict(owner=stranger(w)))),
    account_owner=forged(D, "an account note that belongs to someone else", lambda w: dict(note=dict(owner=stranger(w))),
                         True),
    parents=forged(D, "a deposit with a parent", lambda w: dict(note=dict(parents=1))),
    rule=forged(D, "a deposit under a rule", lambda w: dict(note=dict(conditions_hash=ruled))),
    wide_value=forged(D, "a value of 2^128", lambda w: dict(note=dict(value=1 << 128))),
)


def spend_cases(c):
    return dict(
        compliance_key=forged(c, "a note of an earlier key spent under a compliance key plus a point of order 8",
                              lambda w: dict(key=mixed(w, w.C))),
        foreign_note=forged(c, "an input note that belongs to someone else", lambda w: dict(old=dict(owner=stranger(w)))),
        ruled_note=forged(c, "an input note under a rule", lambda w: dict(old=dict(conditions_hash=ruled))),
        second_nullifier=forged(c, "another c_mint for the same note", lambda w: dict(opened_with=w.pview)),
        torsion_nullifier=forged(c, "c_mint plus a point of order 8, its x in the note", torsion),
        change_asset=forged(c, "a change of another asset", lambda w: dict(change=dict(asset_id=w.want))),
        change_owner=forged(c, "a change to someone else", lambda w: dict(change=dict(owner=stranger(w)))),
        account_change_owner=forged(c, "a change of an account to someone else",
                                    lambda w: dict(change=dict(owner=stranger(w))), True),
        change_parents=forged(c, "a change with another parent", lambda w: dict(change=dict(parents=INDEX + 1))),
        negative_change=forged(c, "a change of 1000 - 5000 mod r", lambda w: (
            dict(amount=5000, change=dict(value=-4000 % R)) if c == W else
            dict(payment=dict(value=4600), change=dict(value=-4000 % R)))),
        signature=forged(c, "signed by another key", lambda w: dict(sk=w.csk)),
        unsigned_params=forged(c, "a signature that does not cover bound_params_hash",
                               lambda w: dict(signed={PARAMS_AT[c]: 0})),
        unsigned_nullifier=forged(c, "a signature that does not cover the nullifier", lambda w: dict(signed={0: 0})),
        unsigned_change=forged(c, "a signature that does not cover the change leaf",
                               lambda w: dict(signed={CHANGE_AT[c]: 0})),
        detached_nullifier=forged(c, "a nullifier hashed from the word 7 in place of the shared secret",
                                  lambda w: dict(shared_x=7)),
        ephemeral_nullifier=forged(c, "a nullifier hashed from the first ephemeral scalar times c_mint",
                                   lambda w: dict(shared_x=word_mul(w.eph1, w.C)[0])),
        wide_input=forged(c, "an input worth 2^129 - 2 split into two values of 2^128 - 1", lambda w: (
            dict(old=dict(value=2 * WIDE), amount=WIDE, change=dict(value=WIDE)) if c == W else
            dict(old=dict(value=2 * WIDE), payment=dict(value=WIDE), change=dict(value=WIDE)))),
        input_version=forged(c, "an input note of the version before",
                             lambda w: dict(old=dict(note_version=NOTE_VERSION - 1))),
        input_version_next=forged(c, "an input note of the version after",
                                  lambda w: dict(old=dict(note_version=NOTE_VERSION + 1))),
        wide_time_word=forged(c, "a key owner's time word plus 2^128", wide_time_word),
        wide_slot=forged(c, "a key owner's keystore slot of 2^20", wide_slot),
        wide_eta=forged(c, "a key owner's keystore leaf with an eta of 2^64", wide_eta),
    )


withdraw_cases = dict(
    spend_cases(W),
    negative_amount=forged(W, "a withdrawal of 1000 - 5000 mod r", lambda w: dict(amount=-4000 % R,
                                                                                change=dict(value=5000))),
    unsigned_amount=forged(W, "a signature that does not cover the amount", lambda w: dict(signed={2: 0})),
    unsigned_asset=forged(W, "a signature that does not cover the asset", lambda w: dict(signed={3: 0})),
)
transfer_cases = dict(
    spend_cases(T),
    payment_asset=forged(T, "a payment of another asset", lambda w: dict(payment=dict(asset_id=w.want))),
    zero_payment=forged(T, "a payment of nothing", lambda w: dict(payment=dict(value=0), change=dict(value=600))),
    same_cek=forged(T, "change_eph = n - payment_eph, so both outputs share one key stream", same_cek),
    payment_owner=forged(T, "a payment note that the payee words do not own",
                         lambda w: dict(payment=dict(owner=w.owner_with(5)))),
    payment_parents=forged(T, "a payment that names its parent", lambda w: dict(payment=dict(parents=INDEX))),
    unsigned_memo=forged(T, "a signature that does not cover the memo", lambda w: dict(signed={3: 0, 4: 0})),
    unsigned_payment=forged(T, "a signature that does not cover the payment leaf", lambda w: dict(signed={1: 0})),
    unsigned_tag=forged(T, "a signature that does not cover the payment tag", lambda w: dict(signed={2: 0})),
)


def aliased(circuit, names):
    """Honest, with every scalar in the range where the word u + n also fits."""
    for seed in range(SEED, SEED + 400):
        w = world(seed)
        w.eph1, w.eph2 = cv.small_word_scalar(0x5678), cv.small_word_scalar(0x9ABC)
        cv.set_nk(w, cv.small_word_scalar(0x1234))
        inputs, public = BUILD[circuit](w)
        if all(hm.other_word(inputs[k]) is not None for k in names):
            alt = {f"{k}_bits": hm.bits252(hm.other_word(inputs[k])) for k in names}
            return dict(record(circuit, w, inputs, public, circom_alt=alt), seed=seed)
    raise AssertionError("no seed with an aliasable signature word")


typed = dict(
    deposit=forged(D, "a note of type 1", lambda w: dict(note=dict(note_type=1))),
    withdraw=forged(W, "a change of type 1", lambda w: dict(change=dict(note_type=1))),
    transfer=forged(T, "a payment and a change of type 1",
                    lambda w: dict(payment=dict(note_type=1), change=dict(note_type=1))),
)
for name, honest in typed.items():
    assert honest["public"] != cv.record(name, "key", SEED, *([BUILD[name](world())[0]] * 2), BUILD[name](world())[1])["public"]

out = dict(source="howl_model.py",
           deposit=dict(cases=deposit_cases, aliased=aliased(D, ("eph",)), typed=typed[D]),
           withdraw=dict(cases=withdraw_cases, aliased=aliased(W, ("nk", "change_eph", "sig_z")), typed=typed[W]),
           transfer=dict(cases=transfer_cases, aliased=aliased(T, ("nk", "payment_eph", "change_eph", "sig_z")),
                         typed=typed[T]))
os.makedirs(os.path.dirname(os.path.abspath(sys.argv[2])), exist_ok=True)
with open(sys.argv[2], "w") as f:
    json.dump(out, f)
    f.write("\n")
print(f"gen_entry_vectors: {len(deposit_cases)} deposit, {len(withdraw_cases)} withdraw and {len(transfer_cases)} "
      f"transfer cases in {sys.argv[2]}")
