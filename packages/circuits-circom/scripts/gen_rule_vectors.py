# SPDX-License-Identifier: Apache-2.0
"""Writes test/vectors/rule.json: rule hashes, and rule_deposit and rule_withdraw witnesses that break exactly one rule
each, hashed and signed as a cheater would, plus one honest witness of each whose scalar words have a second form.
Computed by the second opinion's Python model.

Usage: python3 scripts/gen_rule_vectors.py <path to howl-bls-migration-plan> <output json>
"""
import json
import os
import sys

if len(sys.argv) != 3:
    sys.exit("usage: gen_rule_vectors.py <howl-bls-migration-plan> <out.json>")
sys.path.insert(0, os.path.join(os.path.abspath(sys.argv[1]), "scripts"))
import circom_vectors as cv  # noqa: E402
import howl_model as hm  # noqa: E402
from gen_core_model import mint_leaf  # noqa: E402

R, N, H = hm.R, hm.N, hm.H
SEED = 20261221
INDEX = 4
KIND_TIMELOCK, KIND_HTLC, KIND_ESCROW = 1, 2, 8
HOUR = 3600
B64 = 1 << 64
assert hm.permute([0, 1, 2, 3])[0] == 0x28FF6C4EDF9768C08AE26290487E93449CC8BC155FC2FAD92A344ADCEB3ADA6D
assert hm.TAGS["RULE"] == 0x615EC4DF74ACCCDD and hm.TAGS["MSG_WITHDRAW"] == 0x313F6ED0970287C4
assert H("CORE", 1, 2, 3, 4, 5, 6, 7) == 0x0061CCA4F9523CA4E8756E6FE03EA5ADD5CE1B9AD0780EA5A6E8F2DAE978F863


def timelock(t_abs, delta):
    return [t_abs, delta, 0, 0, 0, 0, 0, 0]


def rule_hash(kind, words):
    return H("RULE", kind, *words)


def world(seed=SEED, account=False):
    return hm.World(seed=seed, account=account, policy="subgroup", rule="circom")


def word_mul(s, p):
    """[2^251 + 1 + u]p for the word u of s: the integer multiple a circuit takes, which matters off the subgroup."""
    return hm.smul(hm.OFFSET + hm.scalar_word(s), p)


def minted(w, n, key, nk_x, ruled):
    """[leaf, eph_x, ciphertext words] of note n: under a rule the leaf of the format, else the leaf of a mint template
    without a rule."""
    cek = word_mul(w.eph1, key)[0]
    at = hm.leaf(n) if ruled else mint_leaf(hm, n)
    return [at, hm.smul(w.eph1, hm.G)[0], *hm.encrypt("ENC", cek, at, hm.head(n, nk_x))]


def deposit(w, words=None, rule=None, note=None, key=None, nk_pub=None, ak=None):
    """The model's rule_deposit with parts replaced: key is the stated compliance key, nk_pub and ak the address keys."""
    words = timelock(0, HOUR) if words is None else words
    rule = rule_hash(KIND_TIMELOCK, words) if rule is None else rule
    key, nk_pub = key or w.C, nk_pub or w.NK
    inputs = hm._mint_only(w, None)
    ak = ak or inputs["ak"]
    owner = inputs["handle"] if w.account else ak[0]
    owner = H("OWNER_ACCOUNT" if w.account else "OWNER", owner, nk_pub[0], w.tag)
    n = hm.note(w.asset, 1000, owner, H("PSI", word_mul(w.eph1, key)[0]), 0, key[0], rule)
    n.update(note or {})
    inputs.update(compliance_pubkey_x=key[0], compliance_pubkey_y=key[1], note=n, ak=ak, nk_pub=nk_pub, rule_words=words)
    m = minted(w, n, key, nk_pub[0], True)
    return inputs, [w.bph, key[0], key[1], m[0], m[1], n["value"], n["asset_id"], *m[2:]]


def withdraw(w, words=None, rule=None, time_word=None, old=None, change=None, amount=250, sk=None, key=None,
             opened_with=None, index=INDEX, shared_x=None):
    """The model's rule_withdraw with parts replaced: key is the stated compliance key and mints the change, the input
    stays a note of the world's key and is opened with opened_with, sk signs, shared_x replaces the shared secret the
    nullifier is hashed from."""
    words = timelock(0, HOUR) if words is None else words
    rule = rule_hash(KIND_TIMELOCK, words) if rule is None else rule
    key = key or w.C
    c_mint = opened_with or w.C
    n = hm.note(w.asset, 1000, w.owner, w.psi_in, 0, w.C[0], rule)
    n.update(old or {})
    path = [H("LEAF", 7, 7, 7)] + w.upper
    nullifier = H("NF", word_mul(w.nk, c_mint)[0] if shared_x is None else shared_x, n["psi"], index)
    ch = hm.note(w.asset, 750, w.owner_with(5), H("PSI", word_mul(w.eph1, key)[0]), index, key[0])
    ch.update(change or {})
    m = minted(w, ch, key, w.NK[0], False)
    sig_r, sig_z = w.sign(H("MSG_WITHDRAW", nullifier, m[0], amount, n["asset_id"], w.bph), sk)
    prefix = dict(hm._prefix(w), compliance_pubkey_x=key[0], compliance_pubkey_y=key[1])
    if time_word is not None:
        prefix["time_word"] = time_word
    inputs = dict(prefix, recipient=0xABCDEF, withdraw_value=amount, old_note=n, ak=w.AK, nk=w.nk, owner_tag=w.tag,
                  keystore=w.keystore, c_mint=c_mint, old_note_index=index, old_note_path=path, sig_r=sig_r, sig_z=sig_z,
                  change_note=ch, change_eph=w.eph1, change_blind=5, rule_words=words)
    root = hm.note_root(hm.leaf(n), index % (1 << 32), path)
    return inputs, [*list(inputs.values())[:8], nullifier, root, n["asset_id"], *m]


for account in (False, True):
    assert deposit(world(account=account)) == hm.rule_deposit(world(account=account))[:2]
    assert withdraw(world(account=account)) == hm.rule_withdraw(world(account=account))[:2]


def record(circuit, w, inputs, public, **extra):
    return cv.record(circuit, "account" if w.account else "key", SEED, inputs, inputs, public, **extra)


def forged(circuit, fault, prepare=lambda w: {}, account=False):
    w = world(account=account)
    build = deposit if circuit == "rule_deposit" else withdraw
    return record(circuit, w, *build(w, **prepare(w)), fault=fault)


def under(words, kind=KIND_TIMELOCK):
    return dict(words=words, rule=rule_hash(kind, words))


def stray(i):
    words = timelock(0, HOUR)
    words[i] = 1
    return under(words)


stranger = lambda w: H("OWNER", w.pak[0], w.pnk[0], w.ptag)
mixed = lambda w, p: hm.padd(p, hm.small_order_point(w.rng))
D, W = "rule_deposit", "rule_withdraw"
NOW, ROOT_TIME = world().now, world().root_time
assert NOW - ROOT_TIME == HOUR

deposit_cases = dict(
    compliance_key=forged(D, "the compliance key plus a point of order 8", lambda w: dict(key=mixed(w, w.C))),
    nk_pub=forged(D, "nk_pub plus a point of order 8", lambda w: dict(nk_pub=mixed(w, w.NK))),
    ak=forged(D, "ak plus a point of order 8", lambda w: dict(ak=mixed(w, w.AK))),
    owner=forged(D, "a note that belongs to someone else", lambda w: dict(note=dict(owner=stranger(w)))),
    account_owner=forged(D, "an account note that belongs to someone else", lambda w: dict(note=dict(owner=stranger(w))),
                         True),
    parents=forged(D, "a deposit with a parent", lambda w: dict(note=dict(parents=1))),
    stray_word=forged(D, "a stray rule word", lambda w: stray(5)),
    wide_t_abs=forged(D, "a 65-bit T_abs", lambda w: under(timelock(B64, HOUR))),
    wide_delta=forged(D, "a 65-bit delta", lambda w: under(timelock(0, B64))),
    other_words=forged(D, "rule words the note does not hold",
                       lambda w: dict(words=timelock(0, HOUR + 1), rule=rule_hash(KIND_TIMELOCK, timelock(0, HOUR)))),
    other_kind=forged(D, "a rule of another kind", lambda w: dict(rule=rule_hash(KIND_HTLC, timelock(0, HOUR)))),
    wide_value=forged(D, "a value of 2^128", lambda w: dict(note=dict(value=1 << 128))),
)
deposit_refused = dict(
    no_rule=forged(D, "a note without the rule", lambda w: dict(rule=0)),
)
deposit_open = dict(
    zero_words=forged(D, "T_abs 0 and delta 0", lambda w: under(timelock(0, 0))),
    widest_words=forged(D, "T_abs and delta at 2^64 - 1", lambda w: under(timelock(B64 - 1, B64 - 1))),
    account_absolute=forged(D, "an account note locked until a date", lambda w: under(timelock(NOW, 0)), True),
)

withdraw_cases = dict(
    compliance_key=forged(W, "a note of an earlier key spent under a compliance key plus a point of order 8",
                          lambda w: dict(key=mixed(w, w.C))),
    second_nullifier=forged(W, "another c_mint for the same note", lambda w: dict(opened_with=w.pview)),
    index_alias=forged(W, "the same leaf at index 4 + 2^32", lambda w: dict(index=INDEX + (1 << 32))),
    plain_note=forged(W, "a plain note spent by the rule circuit", lambda w: dict(rule=0)),
    other_kind=forged(W, "a note under a rule of another kind",
                      lambda w: dict(rule=rule_hash(KIND_HTLC, timelock(0, HOUR)))),
    early_absolute=forged(W, "one second before T_abs", lambda w: under(timelock(NOW + 1, 0))),
    early_relative=forged(W, "one second before the lock opens", lambda w: under(timelock(0, HOUR + 1))),
    young_root=forged(W, "a root stamped one second later", lambda w: dict(time_word=NOW + (ROOT_TIME + 1) * B64)),
    unstamped_root=forged(W, "root time zero with a relative lock", lambda w: dict(time_word=NOW)),
    wrapping_sum=forged(W, "root time + delta = 2^65 - 2, which is 2^64 - 2 mod 2^64", lambda w: dict(
        time_word=(B64 - 1) + (B64 - 1) * B64, **under(timelock(0, B64 - 1)))),
    stray_word=forged(W, "a stray rule word", lambda w: stray(7)),
    negative_t_abs=forged(W, "T_abs = r - 1", lambda w: under(timelock(R - 1, HOUR))),
    negative_delta=forged(W, "delta = r - 1", lambda w: under(timelock(0, R - 1))),
    foreign_note=forged(W, "an input note that belongs to someone else", lambda w: dict(old=dict(owner=stranger(w)))),
    change_rule=forged(W, "a change that keeps the rule",
                       lambda w: dict(change=dict(conditions_hash=rule_hash(KIND_TIMELOCK, timelock(0, HOUR))))),
    change_asset=forged(W, "a change of another asset", lambda w: dict(change=dict(asset_id=w.want))),
    change_owner=forged(W, "a change to someone else", lambda w: dict(change=dict(owner=stranger(w)))),
    account_change_owner=forged(W, "a change of an account to someone else",
                                lambda w: dict(change=dict(owner=stranger(w))), True),
    change_parents=forged(W, "a change with another parent", lambda w: dict(change=dict(parents=INDEX + 1))),
    amount=forged(W, "one more than the note holds", lambda w: dict(amount=251)),
    negative_amount=forged(W, "a withdrawal of 1000 - 5000 mod r", lambda w: dict(amount=-4000 % R,
                                                                                change=dict(value=5000))),
    negative_change=forged(W, "a change of 1000 - 5000 mod r", lambda w: dict(amount=5000,
                                                                            change=dict(value=-4000 % R))),
    signature=forged(W, "signed by another key", lambda w: dict(sk=w.csk)),
    detached_nullifier=forged(W, "a nullifier hashed from the word 7 in place of the shared secret",
                              lambda w: dict(shared_x=7)),
    detached_rule_words=forged(W, "zero rule words for a note locked for an hour, one second after its root",
                               lambda w: dict(words=timelock(0, 0), rule=rule_hash(KIND_TIMELOCK, timelock(0, HOUR)),
                                              time_word=ROOT_TIME + 1 + ROOT_TIME * B64)),
)
withdraw_refused = dict(
    wide_t_abs=forged(W, "a 65-bit T_abs", lambda w: under(timelock(B64, HOUR))),
    wide_delta=forged(W, "a 65-bit delta", lambda w: under(timelock(0, B64))),
)
withdraw_open = dict(
    no_delta_old_root=forged(W, "delta 0 over a root stamped after now", lambda w: dict(
        time_word=NOW + (NOW + 5) * B64, **under(timelock(NOW, 0)))),
    no_delta_no_stamp=forged(W, "delta 0 over an unstamped root", lambda w: dict(time_word=NOW, **under(timelock(0, 0)))),
    both_locks=forged(W, "T_abs = now and delta = the root's age", lambda w: under(timelock(NOW, HOUR))),
    widest=forged(W, "now, T_abs and root time + delta all at 2^64 - 1", lambda w: dict(
        time_word=(B64 - 1) + 1 * B64, **under(timelock(B64 - 1, B64 - 2)))),
)


def aliased(circuit):
    """Honest, with every scalar in the range where the word u + n also fits."""
    for seed in range(SEED, SEED + 400):
        w = world(seed)
        w.eph1 = cv.small_word_scalar(0x5678)
        cv.set_nk(w, cv.small_word_scalar(0x1234))
        if circuit == D:
            inputs, public = deposit(w)
            names = ("eph",)
        else:
            inputs, public = withdraw(w)
            names = ("nk", "change_eph", "sig_z")
        if all(hm.other_word(inputs[k]) is not None for k in names):
            alt = {f"{k}_bits": hm.bits252(hm.other_word(inputs[k])) for k in names}
            return dict(record(circuit, w, inputs, public, circom_alt=alt), seed=seed)
    raise AssertionError("no seed with an aliasable signature word")


EDGE = [0, 1, R - 1, (1 << 128) - 1, B64 - 1, B64]
hashes = [dict(kind=k, words=[hex(x) for x in ws], out=hex(rule_hash(k, ws))) for k, ws in (
    (KIND_TIMELOCK, timelock(0, HOUR)),
    (KIND_TIMELOCK, timelock(1900000000, 0)),
    (KIND_HTLC, [0x0A, 0x0B, 1900000000, 0, 0, 0, 0, 0]),
    (KIND_ESCROW, [1, 2, 3, 4, 5, 6, 7, 8]),
    (KIND_TIMELOCK, [0] * 8),
    (KIND_HTLC, [0] * 8),
    (KIND_TIMELOCK, [R - 1] * 8),
    (KIND_TIMELOCK, [EDGE[i % len(EDGE)] for i in range(8)]),
    (KIND_ESCROW, [EDGE[(i + 3) % len(EDGE)] for i in range(8)]),
)]
assert hashes[0]["out"] == hex(deposit(world())[0]["note"]["conditions_hash"])
assert len({h["out"] for h in hashes}) == len(hashes)

out = dict(source="howl_model.py", hash=hashes,
           rule_deposit=dict(cases=deposit_cases, refused=deposit_refused, open=deposit_open, aliased=aliased(D)),
           rule_withdraw=dict(cases=withdraw_cases, refused=withdraw_refused, open=withdraw_open, aliased=aliased(W)))
os.makedirs(os.path.dirname(os.path.abspath(sys.argv[2])), exist_ok=True)
with open(sys.argv[2], "w") as f:
    json.dump(out, f)
    f.write("\n")
print(f"gen_rule_vectors: {len(hashes)} hashes, {len(deposit_cases) + len(deposit_refused) + len(deposit_open)} rule_deposit and "
      f"{len(withdraw_cases) + len(withdraw_refused) + len(withdraw_open)} rule_withdraw cases in {sys.argv[2]}")
