# SPDX-License-Identifier: Apache-2.0
"""The core of a note as the mint templates without a rule compute it, on the second opinion's model `m`.

Those templates replace the first permutation of H(CORE, 7 words) by the state for [NOTE_VERSION, note_type, 0]: the
constant for note_type 0 plus note_type times its distance to the constant for 1. For a note of that version, without
a rule and of type 0 or 1, this is m.core; for any other note it is what such a template returns once its checks are
taken away.
"""
from gen_mint_core import NOTE_VERSION


def core_state(m):
    return [m.permute([NOTE_VERSION, note_type, 0, 7 * 2 ** 64 + m.TAGS["CORE"]]) for note_type in (0, 1)]


def mint_core(m, n):
    s = [(a + n["note_type"] * (b - a)) % m.R for a, b in zip(*core_state(m))]
    for j, x in enumerate((n["owner"], n["psi"], n["parents"])):
        s[j] = (s[j] + x) % m.R
    s = m.permute(s)
    s[0] = (s[0] + n["c_mint_x"]) % m.R
    core = m.permute(s)[0]
    if n["note_version"] == NOTE_VERSION and n["note_type"] in (0, 1) and n["conditions_hash"] == 0:
        assert core == m.core(n), "a note minted without a rule has the core of the format"
    return core


def mint_leaf(m, n):
    return m.H("LEAF", mint_core(m, n), n["asset_id"], n["value"])
