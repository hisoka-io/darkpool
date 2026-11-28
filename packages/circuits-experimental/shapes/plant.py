#!/usr/bin/env python3
"""Planted failures for the shape prototypes: apply one mutation, run the crate's tests, require the named tests to
go red, restore byte-for-byte (sha256 checked), then one green run of the whole workspace. Needs nargo 1.0.0 on PATH.

    python3 plant.py [log path]
"""
import hashlib, pathlib, re, subprocess, sys

ROOT = pathlib.Path(__file__).resolve().parent
LOG = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else ROOT / "target" / "plant.log")

M = [
    ("M1 dummy posts the real-domain nullifier", "shapes_lib/src/lib.nr",
     "nullifiers[i] = Poseidon2::hash([DUMMY_NF_DOMAIN, dummy_r[i]], 2);", "nullifiers[i] = nf;",
     {"transfer_2in": ["test_dummy_second_input_matches_one_input_transfer"],
      "join_16in": ["test_two_real_fourteen_dummies_kat"]}),
    ("M2 real input skips membership", "shapes_lib/src/lib.nr",
     'assert(computed_root == root, "input not under the shared root");', "let _ = computed_root;",
     {"transfer_2in": ["audit_reject_valued_input_outside_tree"], "join_16in": ["audit_reject_one_input_outside_tree"]}),
    ("M3 dummies may precede real inputs", "shapes_lib/src/lib.nr",
     'assert(!is_dummy[i - 1], "real inputs must precede dummies");', "",
     {"join_16in": ["audit_reject_real_after_dummy"]}),
    ("M4 no index ordering", "shapes_lib/src/lib.nr",
     '(indexes[i - 1] as u32) < (indexes[i] as u32),', "true,",
     {"transfer_2in": ["audit_reject_unordered_inputs", "audit_reject_same_note_twice"],
      "join_16in": ["audit_reject_same_note_twice"]}),
    ("M5 first input may be a dummy", "shapes_lib/src/lib.nr",
     'assert(!is_dummy[0], "the first input must be real");', "",
     {"transfer_2in": ["audit_reject_dummy_first"]}),
    ("M6 no owner check", "shapes_lib/src/lib.nr",
     'assert(note.owner == spender, "spender does not own this note");', "let _ = spender;",
     {"transfer_2in": ["audit_reject_foreign_second_input"]}),
    ("M7 parents slot without the +1 offset", "shapes_lib/src/lib.nr",
     "{ indexes[i] + 1 }", "{ indexes[i] }",
     {"shapes_lib": ["kat_commit_parents_separates_index_zero_from_dummy"],
      "join_16in": ["test_two_real_fourteen_dummies_kat", "test_sixteen_real_inputs"]}),
    ("M8 dummy nullifier domain changed", "shapes_lib/src/lib.nr",
     "0x306129f572d382531d3d5e342d4f14b08f286f3ab09b453c36ca7c028fca2303;",
     "0x306129f572d382531d3d5e342d4f14b08f286f3ab09b453c36ca7c028fca2304;",
     {"shapes_lib": ["kat_dummy_nullifier"]}),
    ("M9 join output parents unbound", "join_16in/src/main.nr",
     "note_out.parents == commit_parents(in_indexes, spent.is_dummy),", "true,",
     {"join_16in": ["audit_reject_packed_parents"]}),
    ("M10 dummy index reaches change parents", "transfer_2in/src/main.nr",
     "let second_parent = if spent.is_dummy[1] { 0 } else { in_indexes[1] };", "let second_parent = in_indexes[1];",
     {"transfer_2in": ["test_dummy_index_stays_out_of_parents"]}),
    ("M11 transfer_2in conservation inflated", "transfer_2in/src/main.nr",
     "[in_notes[0].value, in_notes[1].value],", "[in_notes[0].value, in_notes[1].value + 1],",
     {"transfer_2in": ["audit_reject_value_inflation"]}),
    ("M12 perkey conservation inflated", "transfer_2in_perkey/src/main.nr",
     "[note_a.value, note_b.value],", "[note_a.value, note_b.value + 1],",
     {"transfer_2in_perkey": ["audit_reject_value_inflation"]}),
    ("M13 envelope conservation inflated", "envelope_2x2/src/main.nr",
     "[in_notes[0].value, in_notes[1].value],", "[in_notes[0].value, in_notes[1].value + 1],",
     {"envelope_2x2": ["audit_reject_value_inflation"]}),
    ("M14 aggregator statement layout", "aggregate_2/src/main.nr",
     "pi[1] = cy;", "pi[1] = cx;",
     {"aggregate_2": ["test_statement_layout_puts_the_compliance_key_first"]}),
    ("M15 join conservation inflated", "join_16in/src/main.nr",
     "conservation::assert_conserved(values, [note_out.value], 0);",
     "conservation::assert_conserved(values, [note_out.value - 1], 0);",
     {"join_16in": ["audit_reject_value_inflation"]}),
    ("M16 index ordering relaxed to <=", "shapes_lib/src/lib.nr",
     '(indexes[i - 1] as u32) < (indexes[i] as u32),', '(indexes[i - 1] as u32) <= (indexes[i] as u32),',
     {"transfer_2in": ["audit_reject_same_note_twice"], "join_16in": ["audit_reject_same_note_twice"]}),
    ("M17 parents list packing loses the slot offset", "shapes_lib/src/lib.nr",
     "words[w] += slots[i] * shift;", "words[w] += slots[i];",
     {"shapes_lib": ["test_parents_list_roundtrip_at_the_slot_bounds", "kat_parents_list_ciphertext"],
      "join_16in": ["test_two_real_fourteen_dummies_kat", "test_sixteen_real_inputs"]}),
    ("M18 parents list keyed off a public field", "join_16in/src/main.nr",
     "encrypt_parents_list(in_indexes, spent.is_dummy, note_out.psi);",
     "encrypt_parents_list(in_indexes, spent.is_dummy, note_out.owner);",
     {"join_16in": ["test_two_real_fourteen_dummies_kat", "test_sixteen_real_inputs"]}),
]

ANSI = re.compile(r"\x1b\[[0-9;]*m")


def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


def nargo_test(pkg):
    r = subprocess.run(["nargo", "test", "--package", pkg], cwd=ROOT, capture_output=True, text=True)
    return r.returncode, ANSI.sub("", r.stdout + r.stderr)


def failed_tests(out):
    return set(re.findall(r"Testing (\w+) \.\.\. FAIL", out))


ok = True
with LOG.open("w") as log:
    for name, rel, old, new, expect in M:
        f = ROOT / rel
        before = sha(f)
        src = f.read_text()
        if src.count(old) != 1:
            log.write(f"{name}: mutation anchor found {src.count(old)} times, expected 1\n")
            ok = False
            continue
        f.write_text(src.replace(old, new, 1))
        log.write(f"=== {name} ({rel})\n  sha256 before {before}\n  mutated       {sha(f)}\n")
        try:
            for pkg, tests in expect.items():
                rc, out = nargo_test(pkg)
                red = failed_tests(out)
                summary = [l for l in out.splitlines() if "passed" in l or "failed" in l][-1:]
                log.write(f"  nargo test --package {pkg}: rc={rc} {summary}\n  red: {sorted(red)}\n")
                for t in tests:
                    hit = t in red
                    log.write(f"  expect red {t}: {'RED' if hit else 'STILL GREEN'}\n")
                    ok &= hit
        finally:
            f.write_text(src)
        after = sha(f)
        log.write(f"  sha256 after  {after} {'restored' if after == before else 'NOT RESTORED'}\n")
        ok &= after == before
        log.flush()
    r = subprocess.run(["nargo", "test", "--workspace"], cwd=ROOT, capture_output=True, text=True)
    out = ANSI.sub("", r.stdout + r.stderr)
    log.write("=== green run after restore: nargo test --workspace rc=%d\n" % r.returncode)
    log.write("\n".join(l for l in out.splitlines() if "passed" in l or "failed" in l or "FAIL" in l) + "\n")
    ok &= r.returncode == 0
    log.write(f"RESULT {'all mutations red, all restored, green after' if ok else 'PLANT CHECK FAILED'}\n")
sys.exit(0 if ok else 1)
