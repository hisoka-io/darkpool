#!/usr/bin/env python3
"""Translate `noir-inspector print-acir` output (Noir 1.0.0) into Lean data for HowlLean.Acir.

usage: acir2lean.py <print-acir.txt> <artifact.json> <out-dir> <Namespace> [--chunk N] [--parts K]
                    [--witness <witness.gz>] [--anchors <anchors.json>]

Derived from ethsystems/shielded-pool-model circuits-acir/scripts/acir2lean.py (commit a5e95a0,
MIT OR Apache-2.0), extended with the opcode kinds the Howl circuits compile to under Noir 1.0.0:
BLACKBOX::POSEIDON2_PERMUTATION, memory INIT and memory READ. Every ASSERT, RANGE, POSEIDON2, INIT
and READ line is re-printed from its parsed form and must equal the input line byte for byte, so an
unparsed shape fails closed. BRILLIG lines are matched by a strict pattern but not re-printed; they
carry no constraint in the semantics, so a misparse cannot add one.

With --anchors, finds every opcode shape the Lean lemmas cite by unification instead of by fixed index
and writes Data/Anchors.lean. A shape no opcode matches gets the out-of-range index `opcodes.length`,
so only the lemmas that cite it fail in the kernel and the other theorems still check.

With --witness, decodes a `nargo execute` witness (msgpack-compact, format byte 3) and checks it
against the parsed constraints: every ASSERT and RANGE holds, and the permutation calls form a
function (equal inputs give equal outputs), which is the non-vacuity premise of the Lean theorems.
"""
import gzip
import hashlib
import json
import os
import re
import sys

P = 21888242871839275222246405745257275088548364400416034343698204186575808495617

TERM_RE = re.compile(r'^(?:(\d+)\*)?w(\d+)(?:\*w(\d+))?$')
CONST_RE = re.compile(r'^\d+$')
RANGE_RE = re.compile(r'^BLACKBOX::RANGE input: w(\d+), bits: (\d+)$')
PERM_RE = re.compile(r'^BLACKBOX::POSEIDON2_PERMUTATION inputs: \[(.*)\], outputs: \[(.*)\]$')
BRILLIG_RE = re.compile(r'^BRILLIG CALL func: (\d+), predicate: (.*), inputs: \[(.*)\], outputs: \[(.*)\]$')
ASSERT_RE = re.compile(r'^ASSERT (0|w\d+) = (.*)$')
INIT_RE = re.compile(r'^INIT b(\d+) = \[(.*)\]$')
READ_RE = re.compile(r'^READ w(\d+) = b(\d+)\[w(\d+)\]$')
PARAMS_RE = re.compile(r'^(private parameters|public parameters|return values): \[(.*)\]$')


def die(msg):
    sys.exit(f"acir2lean: {msg}")


def parse_wlist(s):
    s = s.strip()
    if s == '':
        return []
    out = []
    for x in s.split(', '):
        if not re.fullmatch(r'w\d+', x):
            die(f"bad witness list item {x!r}")
        out.append(int(x[1:]))
    return out


def fmt_wlist(ws):
    return '[' + ', '.join(f'w{w}' for w in ws) + ']'


def parse_rhs(s, lineno):
    pieces = re.split(r' ([+-]) ', s)
    first = pieces[0]
    signed = [(-1, first[1:])] if first.startswith('-') else [(1, first)]
    for i in range(1, len(pieces), 2):
        signed.append((1 if pieces[i] == '+' else -1, pieces[i + 1]))
    mul, lin, const = [], [], None
    for idx, (sg, body) in enumerate(signed):
        m = TERM_RE.match(body)
        if m:
            if const is not None:
                die(f"line {lineno}: term after constant")
            c = sg * (int(m.group(1)) if m.group(1) else 1)
            if m.group(3) is not None:
                if lin:
                    die(f"line {lineno}: product term after linear term")
                mul.append((c, int(m.group(2)), int(m.group(3))))
            else:
                lin.append((c, int(m.group(2))))
        elif CONST_RE.match(body):
            if idx != len(signed) - 1:
                die(f"line {lineno}: constant not last")
            const = sg * int(body)
        else:
            die(f"line {lineno}: cannot parse term {body!r}")
    return mul, lin, (0 if const is None else const)


def fmt_term(coef, ws, first):
    wstr = '*'.join(f'w{w}' for w in ws)
    if first:
        if coef == 1:
            return wstr
        if coef == -1:
            return '-' + wstr
        return f'{coef}*{wstr}'
    sign = ' - ' if coef < 0 else ' + '
    a = abs(coef)
    return sign + (wstr if a == 1 else f'{a}*{wstr}')


def reprint_assert(lhs, mul, lin, const):
    out = 'ASSERT ' + ('0' if lhs is None else f'w{lhs}') + ' = '
    printed = False
    for (c, i, j) in mul:
        out += fmt_term(c, [i, j], not printed)
        printed = True
    for (c, i) in lin:
        out += fmt_term(c, [i], not printed)
        printed = True
    if const == 0:
        if not printed:
            out += '0'
    elif printed:
        out += (' - ' if const < 0 else ' + ') + str(abs(const))
    else:
        out += str(const)
    return out


def parse_func0(lines):
    funcs = [i for i, l in enumerate(lines) if re.fullmatch(r'func \d+', l)]
    if len(funcs) != 1 or lines[funcs[0]] != 'func 0':
        die(f"expected exactly one ACIR function, found {len(funcs)}")
    start = funcs[0] + 1
    end = start
    while end < len(lines) and lines[end] != '':
        end += 1
    body = lines[start:end]
    header = {}
    for l in body[:3]:
        m = PARAMS_RE.match(l)
        if not m:
            die(f"bad header line {l!r}")
        header[m.group(1)] = parse_wlist(m.group(2))
    ops = []
    for n, l in enumerate(body[3:], start=start + 4):
        if l.startswith('ASSERT '):
            m = ASSERT_RE.match(l)
            if not m:
                die(f"line {n}: bad ASSERT")
            lhs = None if m.group(1) == '0' else int(m.group(1)[1:])
            mul, lin, const = parse_rhs(m.group(2), n)
            if reprint_assert(lhs, mul, lin, const) != l:
                die(f"line {n}: reprint mismatch")
            for t in mul + lin:
                if abs(t[0]) >= P:
                    die(f"line {n}: coefficient out of range")
            if abs(const) >= P:
                die(f"line {n}: constant out of range")
            ops.append(('assert', lhs, mul, lin, const))
        elif l.startswith('BLACKBOX::RANGE '):
            m = RANGE_RE.match(l)
            if not m or f'BLACKBOX::RANGE input: w{m.group(1)}, bits: {m.group(2)}' != l:
                die(f"line {n}: bad RANGE")
            ops.append(('range', int(m.group(1)), int(m.group(2))))
        elif l.startswith('BLACKBOX::POSEIDON2_PERMUTATION '):
            m = PERM_RE.match(l)
            if not m:
                die(f"line {n}: bad POSEIDON2_PERMUTATION")
            ins, outs = parse_wlist(m.group(1)), parse_wlist(m.group(2))
            if len(ins) != 4 or len(outs) != 4:
                die(f"line {n}: permutation width is not 4")
            if f'BLACKBOX::POSEIDON2_PERMUTATION inputs: {fmt_wlist(ins)}, outputs: {fmt_wlist(outs)}' != l:
                die(f"line {n}: reprint mismatch")
            ops.append(('perm', ins, outs))
        elif l.startswith('BLACKBOX::'):
            die(f"line {n}: unsupported black box {l[:60]!r}")
        elif l.startswith('BRILLIG CALL '):
            m = BRILLIG_RE.match(l)
            if not m:
                die(f"line {n}: bad BRILLIG CALL")
            outs_text = m.group(4)
            if not re.fullmatch(r'[\[\]w\d, ]*', outs_text):
                die(f"line {n}: bad BRILLIG outputs")
            ops.append(('brillig', int(m.group(1)), [int(x) for x in re.findall(r'w(\d+)', outs_text)]))
        elif l.startswith('INIT '):
            m = INIT_RE.match(l)
            if not m:
                die(f"line {n}: bad INIT")
            init = parse_wlist(m.group(2))
            if f'INIT b{m.group(1)} = {fmt_wlist(init)}' != l:
                die(f"line {n}: reprint mismatch")
            ops.append(('init', int(m.group(1)), init))
        elif l.startswith('READ '):
            m = READ_RE.match(l)
            if not m:
                die(f"line {n}: bad READ")
            if f'READ w{m.group(1)} = b{m.group(2)}[w{m.group(3)}]' != l:
                die(f"line {n}: reprint mismatch")
            ops.append(('read', int(m.group(2)), int(m.group(1)), int(m.group(3))))
        else:
            die(f"line {n}: unsupported opcode {l[:60]!r}")
    return body, header, ops


def lean_int(c):
    return f'({c})' if c < 0 else str(c)


def lean_op(op):
    k = op[0]
    if k == 'assert':
        _, lhs, mul, lin, const = op
        lhs_s = 'none' if lhs is None else f'(some {lhs})'
        mul_s = ', '.join(f'({lean_int(c)}, {i}, {j})' for (c, i, j) in mul)
        lin_s = ', '.join(f'({lean_int(c)}, {i})' for (c, i) in lin)
        return f'  .assertZero {lhs_s} ⟨[{mul_s}], [{lin_s}], {lean_int(const)}⟩'
    if k == 'range':
        return f'  .range {op[1]} {op[2]}'
    if k == 'perm':
        return f'  .perm [{", ".join(map(str, op[1]))}] [{", ".join(map(str, op[2]))}]'
    if k == 'brillig':
        return f'  .brilligCall {op[1]} [{", ".join(map(str, op[2]))}]'
    if k == 'init':
        return f'  .memInit {op[1]} [{", ".join(map(str, op[2]))}]'
    return f'  .memRead {op[1]} {op[2]} {op[3]}'


def abi_layout(art):
    def size(t):
        k = t['kind']
        if k in ('field', 'integer', 'boolean'):
            return 1
        if k == 'array':
            return t['length'] * size(t['type'])
        if k == 'struct':
            return sum(size(f['type']) for f in t['fields'])
        if k == 'tuple':
            return sum(size(f) for f in t['fields'])
        die(f"unknown ABI kind {k}")

    def names(prefix, t):
        k = t['kind']
        if k in ('field', 'integer', 'boolean'):
            return [prefix]
        if k == 'array':
            return [n for i in range(t['length']) for n in names(f'{prefix}[{i}]', t['type'])]
        if k == 'struct':
            return [n for f in t['fields'] for n in names(f'{prefix}.{f["name"]}', f['type'])]
        if k == 'tuple':
            return [n for i, f in enumerate(t['fields']) for n in names(f'{prefix}.{i}', f)]
        die(f"unknown ABI kind {k}")

    idx, pub, priv, param_names = 0, [], [], []
    for p in art['abi']['parameters']:
        s = size(p['type'])
        nm = names(p['name'], p['type'])
        if len(nm) != s:
            die("ABI name flattening disagrees with the ABI size")
        param_names += nm
        (pub if p['visibility'] == 'public' else priv).extend(range(idx, idx + s))
        idx += s
    return pub, priv, param_names


def decode_msgpack(b, i):
    t = b[i]
    if t <= 0x7f:
        return t, i + 1
    if 0x80 <= t <= 0x8f:
        return decode_map(b, i + 1, t & 0x0f)
    if 0x90 <= t <= 0x9f:
        return decode_arr(b, i + 1, t & 0x0f)
    if 0xa0 <= t <= 0xbf:
        n = t & 0x1f
        return b[i + 1:i + 1 + n].decode(), i + 1 + n
    if t == 0xc0:
        return None, i + 1
    if t in (0xc2, 0xc3):
        return t == 0xc3, i + 1
    if t in (0xc4, 0xc5, 0xc6):
        w = {0xc4: 1, 0xc5: 2, 0xc6: 4}[t]
        n = int.from_bytes(b[i + 1:i + 1 + w], 'big')
        s = i + 1 + w
        return bytes(b[s:s + n]), s + n
    if t in (0xcc, 0xcd, 0xce, 0xcf):
        w = {0xcc: 1, 0xcd: 2, 0xce: 4, 0xcf: 8}[t]
        return int.from_bytes(b[i + 1:i + 1 + w], 'big'), i + 1 + w
    if t in (0xdc, 0xdd):
        w = {0xdc: 2, 0xdd: 4}[t]
        return decode_arr(b, i + 1 + w, int.from_bytes(b[i + 1:i + 1 + w], 'big'))
    if t in (0xde, 0xdf):
        w = {0xde: 2, 0xdf: 4}[t]
        return decode_map(b, i + 1 + w, int.from_bytes(b[i + 1:i + 1 + w], 'big'))
    die(f"unsupported msgpack type 0x{t:02x} at {i}")


def decode_arr(b, i, n):
    out = []
    for _ in range(n):
        v, i = decode_msgpack(b, i)
        out.append(v)
    return out, i


def decode_map(b, i, n):
    out = {}
    for _ in range(n):
        k, i = decode_msgpack(b, i)
        v, i = decode_msgpack(b, i)
        out[k] = v
    return out, i


def decode_witness(path):
    raw = gzip.open(path).read()
    if raw[0] != 3:
        die(f"witness format byte {raw[0]} != 3 (msgpack-compact)")
    val, end = decode_msgpack(raw, 1)
    if end != len(raw):
        die("trailing bytes in witness")
    stack = val[0]
    if len(stack) != 1 or stack[0][0] != 0:
        die("expected one witness stack item for function 0")
    out = {}
    for k, v in stack[0][1].items():
        if not isinstance(v, bytes) or len(v) != 32:
            die("unexpected field encoding in witness")
        x = int.from_bytes(v, 'big')
        if x >= P:
            die("non-canonical field element in witness")
        out[k] = x
    return out


def check_witness(ops, wv):
    get = lambda i: wv.get(i, 0)
    bad = []
    table = {}
    for k, op in enumerate(ops):
        if op[0] == 'assert':
            _, lhs, mul, lin, const = op
            rhs = sum(c * get(i) * get(j) for (c, i, j) in mul) + sum(c * get(i) for (c, i) in lin) + const
            if ((get(lhs) if lhs is not None else 0) - rhs) % P != 0:
                bad.append(k)
        elif op[0] == 'range':
            if get(op[1]) >= 2 ** op[2]:
                bad.append(k)
        elif op[0] == 'perm':
            key = tuple(get(i) for i in op[1])
            val = tuple(get(i) for i in op[2])
            if table.setdefault(key, val) != val:
                bad.append(k)
    return bad


def unify(pat, val, env):
    if isinstance(pat, str) and pat.startswith('$'):
        if not isinstance(val, int):
            return None
        if pat in env:
            return env if env[pat] == val else None
        return {**env, pat: val}
    if isinstance(pat, list):
        if not isinstance(val, (list, tuple)) or len(pat) != len(val):
            return None
        for p, v in zip(pat, val):
            env = unify(p, v, env)
            if env is None:
                return None
        return env
    return env if pat == val else None


def find_group(ops, pats, env, found):
    if not pats:
        return env, found
    for k, op in enumerate(ops):
        e = unify(pats[0]['op'], list(op), env)
        if e is not None:
            r = find_group(ops, pats[1:], e, {**found, pats[0]['name']: k})
            if r is not None:
                return r
    return None


def locate_anchors(ops, spec):
    idx, wit, missing = {}, {}, []
    for g in spec['groups']:
        r = find_group(ops, g['ops'], {}, {})
        if r is None:
            missing.append(g['name'])
            for o in g['ops']:
                idx[o['name']] = len(ops)
            for o in g['ops']:
                for v in re.findall(r'"\$(\w+)"', json.dumps(o['op'])):
                    wit.setdefault(v, 0)
            continue
        env, found = r
        idx.update(found)
        for v, w in env.items():
            wit[v[1:]] = w
    return idx, wit, missing


def main():
    args = sys.argv[1:]
    chunk, parts, witness = 256, 8, None
    anchors = None
    for flag in ('--chunk', '--parts', '--witness', '--anchors'):
        if flag in args:
            k = args.index(flag)
            v = args[k + 1]
            del args[k:k + 2]
            if flag == '--chunk':
                chunk = int(v)
            elif flag == '--parts':
                parts = int(v)
            elif flag == '--witness':
                witness = v
            else:
                anchors = v
    if len(args) != 4:
        die(__doc__)
    txt_path, art_path, out_dir, ns = args
    raw = open(txt_path, 'rb').read()
    body, header, ops = parse_func0(raw.decode().split('\n'))
    art = json.load(open(art_path))
    pub, priv, param_names = abi_layout(art)
    if pub != header['public parameters'] or priv != header['private parameters']:
        die("ABI layout does not match the printed parameter lists")
    func0_sha = hashlib.sha256(('\n'.join(body) + '\n').encode()).hexdigest()
    src_note = [f'func 0 print sha256: {func0_sha}',
                f'artifact bytecode sha256: {hashlib.sha256(art["bytecode"].encode()).hexdigest()}',
                f'noir_version: {art.get("noir_version")} -/']
    nchunks = (len(ops) + chunk - 1) // chunk
    per = (nchunks + parts - 1) // parts
    pdir = os.path.join(out_dir, 'Data')
    os.makedirs(pdir, exist_ok=True)
    files, imports = {}, []
    for j in range(parts):
        c_lo, c_hi = j * per, min(nchunks, (j + 1) * per)
        if c_lo >= c_hi:
            die("too many parts for the chunk count")
        mod = f'HowlLean.Acir.{ns}.Data.Part{j}'
        imports.append(mod)
        L = ['import HowlLean.Acir.Semantics', '', f'/-! Generated by scripts/acir2lean.py. Do not edit.',
             f'Part {j} of {parts}: chunks {c_lo} to {c_hi - 1}.'] + src_note
        L += ['', 'set_option maxRecDepth 16384', '', f'namespace HowlLean.Acir.{ns}', '', 'open HowlLean.Acir', '']
        for c in range(c_lo, c_hi):
            L.append(f'noncomputable def chunk{c} : List Opcode := [')
            L.append(',\n'.join(lean_op(op) for op in ops[c * chunk:(c + 1) * chunk]))
            L += [']', '']
        L += [f'end HowlLean.Acir.{ns}', '']
        files[os.path.join(pdir, f'Part{j}.lean')] = '\n'.join(L)
    names = [f'chunk{c}' for c in range(nchunks)]
    missing = []
    if anchors is not None:
        idx, wit, missing = locate_anchors(ops, json.load(open(anchors)))
        mod = f'HowlLean.Acir.{ns}.Data.Anchors'
        imports.append(mod)
        A = [f'/-! Generated by scripts/acir2lean.py from {os.path.basename(anchors)}. Do not edit.'] + src_note
        A += ['', f'namespace HowlLean.Acir.{ns}.Anchor', '']
        A += [f'def {k} : Nat := {v}' for k, v in idx.items()]
        A += [f'def w_{k} : Nat := {v}' for k, v in wit.items()]
        A += ['', f'end HowlLean.Acir.{ns}.Anchor', '']
        files[os.path.join(pdir, 'Anchors.lean')] = '\n'.join(A)
    L = [f'import {m}' for m in imports]
    L += ['', f'/-! Generated by scripts/acir2lean.py. Do not edit.'] + src_note
    L += ['', f'namespace HowlLean.Acir.{ns}', '', 'open HowlLean.Acir', '',
          'noncomputable def opcodes : List Opcode :=',
          '  ' + ' ++\n  ('.join(names) + ')' * (len(names) - 1), '',
          'noncomputable def circuit : Circuit where',
          f'  publicParams := {header["public parameters"]}',
          f'  returnValues := {header["return values"]}',
          '  opcodes := opcodes', '',
          'def paramNames : List String := [' + ', '.join(json.dumps(x) for x in param_names) + ']', '',
          f'end HowlLean.Acir.{ns}', '']
    files[os.path.join(out_dir, 'Data.lean')] = '\n'.join(L)
    for path, text in files.items():
        with open(path, 'w') as f:
            f.write(text)
    counts = {}
    for op in ops:
        counts[op[0]] = counts.get(op[0], 0) + 1
    meta = {'func0_sha256': func0_sha, 'noir_version': art.get('noir_version'), 'opcodes': len(ops),
            'counts': counts, 'chunks': nchunks, 'parts': parts,
            'reprinted_lines': len(ops) - counts.get('brillig', 0),
            'pattern_only_lines': {'brillig': counts.get('brillig', 0)}}
    if anchors is not None:
        meta['anchors_missing'] = missing
    if witness is not None:
        bad = check_witness(ops, decode_witness(witness))
        meta['witness_failing_opcodes'] = bad
        if bad:
            print(json.dumps(meta, indent=1))
            die(f"solved witness fails {len(bad)} opcodes, first {bad[:5]}")
    print(json.dumps(meta, indent=1))


if __name__ == '__main__':
    main()
