#!/usr/bin/env node
// Switches off one check at a time in a scratch copy of the crate and runs the tests named for it: each must fail.
// Every check sits behind its own gate, `plant_on(n) && (check)`, so one build serves all plants: HOWL_PLANT=n,...
// switches gates off at run time. The gated copy first runs the suite green with nothing switched off; at the end
// the files are restored byte for byte (sha256 checked against the crate's) and the suite runs green again.
// The crate itself is never edited. Needs HOWL_PHASE1_DIR or ../build/phase1/phase1radix2m10.
// Usage: node prover/tests/plants.mjs [--only name[,name...]] [--list]
//
// The plants named in LAB are ported from noir-groth16-bls12-381 scripts/plants.py, suite "ceremony" (MIT OR Apache-2.0).
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const CRATE = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const CEREMONY = "src/ceremony.rs";

const cond = (gate, c) => ({
  find: `if ${c} {`,
  gated: `if @{${gate}} && (${c}) {`,
});
const FIXED = (
  who,
) => `    if (@{${who}-alpha} && a.vk.alpha_g1 != b.vk.alpha_g1)
        || (@{${who}-beta-g1} && a.beta_g1 != b.beta_g1)
        || (@{${who}-beta-g2} && a.vk.beta_g2 != b.vk.beta_g2)
        || (@{${who}-gamma} && a.vk.gamma_g2 != b.vk.gamma_g2)
        || (@{${who}-ic} && a.vk.gamma_abc_g1 != b.vk.gamma_abc_g1)
    {`;
const FIXED_FIND = `    if a.vk.alpha_g1 != b.vk.alpha_g1
        || a.beta_g1 != b.beta_g1
        || a.vk.beta_g2 != b.vk.beta_g2
        || a.vk.gamma_g2 != b.vk.gamma_g2
        || a.vk.gamma_abc_g1 != b.vk.gamma_abc_g1
    {`;
const QUERIES_FIND =
  "if a.a_query != b.a_query || a.b_g1_query != b.b_g1_query || a.b_g2_query != b.b_g2_query {";
const QUERIES = (who) =>
  `if (@{${who}-a-query} && a.a_query != b.a_query) || (@{${who}-b-g1-query} && a.b_g1_query != b.b_g1_query) || (@{${who}-b-g2-query} && a.b_g2_query != b.b_g2_query) {`;
const POINT_FIND =
  "if !p.is_on_curve() || !p.is_in_correct_subgroup_assuming_on_curve() {";
const POINT = (g) =>
  `if @{phase1-${g}-point} && (!p.is_on_curve() || (@{phase1-${g}-subgroup} && !p.is_in_correct_subgroup_assuming_on_curve())) {`;
const INFINITY =
  "c.s.is_zero() || c.s_delta.is_zero() || c.r_delta.is_zero() || c.delta_after.is_zero()";
const KNOWLEDGE = "!same_ratio((c.s, c.s_delta), (r, c.r_delta))";
const FLAGS = "b[0] & ZCASH_FLAG_BITS != 0";

// `find` occurs `of` times in the file (default once); occurrence `nth` (default 0) becomes `gated`.
const SITES = [
  cond("phase1-canonical-coordinate", "x.into_bigint().to_bytes_be() != b"),
  { ...cond("phase1-g1-flag-bits", FLAGS), nth: 0, of: 2 },
  { ...cond("phase1-g2-flag-bits", FLAGS), nth: 1, of: 2 },
  { find: POINT_FIND, gated: POINT("g1"), nth: 0, of: 2 },
  { find: POINT_FIND, gated: POINT("g2"), nth: 1, of: 2 },
  cond("phase1-exponent", "exp == 0 || exp > Fr::TWO_ADICITY"),
  cond("phase1-file-length", "data.len() != want"),
  cond("phase1-list-lengths", "m < 2 || lengths.iter().any(|n| *n != m)"),
  cond("phase1-sum", "sum.into_affine() != g1"),
  cond(
    "phase1-g1-g2",
    "!same_ratio((g1, c1.into_affine()), (g2, c2.into_affine()))",
  ),
  cond(
    "phase1-beta-coefficients",
    "!same_ratio((c1.into_affine(), b1.into_affine()), (g2, self.beta_g2))",
  ),
  cond(
    "phase1-beta-g1-g2",
    "!same_ratio((g1, self.beta_g1), (g2, self.beta_g2))",
  ),
  cond(
    "phase1-alpha-coefficients",
    "!same_ratio((self.alpha_g1, a1.into_affine()), (g2, c2.into_affine()))",
  ),
  cond("phase1-domain-size", "domain.size() != m"),
  cond("phase1-h-chain", "!same_ratio((lo, hi), (g2, tau_g2))"),
  cond(
    "phase1-lagrange",
    "!same_ratio((c1.into_affine(), (shifted + vanishing).into_affine()), (g2, tau_g2))",
  ),
  cond("init-domain", "m != p1.coeffs_g1.len()"),
  {
    find: "position(|p| p.is_zero())",
    gated: "position(|p| @{init-unused-wire} && p.is_zero())",
  },
  cond("chain-cs-hash", "initial.cs_hash != current.cs_hash"),
  { find: QUERIES_FIND, gated: QUERIES("chain"), nth: 0, of: 2 },
  { find: QUERIES_FIND, gated: QUERIES("step"), nth: 1, of: 2 },
  { find: FIXED_FIND, gated: FIXED("chain"), nth: 0, of: 2 },
  { find: FIXED_FIND, gated: FIXED("step"), nth: 1, of: 2 },
  {
    find: "if a.h_query.len() != b.h_query.len() || a.l_query.len() != b.l_query.len() {",
    gated:
      "if (@{chain-h-length} && a.h_query.len() != b.h_query.len()) || (@{chain-l-length} && a.l_query.len() != b.l_query.len()) {",
  },
  { ...cond("chain-transcript", "t != c.transcript"), nth: 0, of: 2 },
  { ...cond("step-transcript", "t != c.transcript"), nth: 1, of: 2 },
  { ...cond("chain-infinity", INFINITY), nth: 0, of: 2 },
  { ...cond("step-infinity", INFINITY), nth: 1, of: 2 },
  { ...cond("chain-proof-of-knowledge", KNOWLEDGE), nth: 0, of: 2 },
  { ...cond("step-proof-of-knowledge", KNOWLEDGE), nth: 1, of: 2 },
  cond(
    "chain-delta-link",
    "!same_ratio((delta, c.delta_after), (r, c.r_delta))",
  ),
  cond("chain-final-delta", "delta != b.delta_g1"),
  cond(
    "chain-delta-g1-g2",
    "!same_ratio((G1Affine::generator(), delta), (G2Affine::generator(), b.vk.delta_g2))",
  ),
  cond(
    "chain-h",
    "!same_ratio((new_h, old_h), (G2Affine::generator(), b.vk.delta_g2))",
  ),
  cond(
    "chain-l",
    "!same_ratio((new_l, old_l), (G2Affine::generator(), b.vk.delta_g2))",
  ),
  cond("step-cs-hash", "before.cs_hash != after.cs_hash"),
  cond(
    "step-count",
    "after.contributions.len() != before.contributions.len() + 1",
  ),
  cond(
    "step-prefix",
    "after.contributions[..before.contributions.len()] != before.contributions[..]",
  ),
  cond(
    "step-delta-link",
    "!same_ratio((a.delta_g1, c.delta_after), (r, c.r_delta))",
  ),
  cond("step-record-delta", "c.delta_after != b.delta_g1"),
  cond(
    "step-delta-g1-g2",
    "!same_ratio((G1Affine::generator(), b.delta_g1), (G2Affine::generator(), b.vk.delta_g2))",
  ),
  cond("step-h", "!same_ratio((new_h, old_h), (a.vk.delta_g2, b.vk.delta_g2))"),
  cond("step-l", "!same_ratio((new_l, old_l), (a.vk.delta_g2, b.vk.delta_g2))"),
  cond("merge-length", "v1.len() != v2.len()"),
  cond("export-no-contribution", "p.contributions.is_empty()"),
  cond("export-gamma-delta", "p.pk.vk.gamma_g2 == p.pk.vk.delta_g2"),
  {
    find: "if !v.starts_with(MAGIC) || v.len() < MAGIC.len() + 64 {",
    gated:
      "if (@{params-magic} && !v.starts_with(MAGIC)) || v.len() < MAGIC.len() + 64 {",
  },
  cond("params-trailing-bytes", "!rest.is_empty()"),
  {
    file: "src/solidity.rs",
    ...cond("verifier-gamma-delta", 's("neg_gamma_g2")? == s("neg_delta_g2")?'),
  },
  {
    file: "src/main.rs",
    ...cond("export-vk-gamma-delta", "vk.gamma_g2 == vk.delta_g2"),
  },
];

const CHAIN_FIXED = "every_changed_fixed_part_is_rejected_by_the_chain_check";
const STEP_FIXED = "every_changed_fixed_part_is_rejected_by_the_step_check";
const OUTSIDE = "phase1_with_a_point_outside_the_subgroup_is_rejected";
const FILE = "phase1_file_of_another_length_or_name_is_rejected";

// One plant per gate: the tests that must fail with that one check off.
const SINGLE = {
  "phase1-canonical-coordinate": [
    "phase1_with_a_coordinate_above_the_modulus_is_rejected",
  ],
  "phase1-g1-flag-bits": ["phase1_with_a_flag_bit_set_is_rejected"],
  "phase1-g2-flag-bits": ["phase1_with_a_flag_bit_set_is_rejected"],
  "phase1-g1-point": ["phase1_with_a_flipped_byte_is_rejected"],
  "phase1-g1-subgroup": [OUTSIDE],
  "phase1-g2-point": ["phase1_with_a_g2_point_off_the_curve_is_rejected"],
  "phase1-g2-subgroup": [OUTSIDE],
  "phase1-exponent": [FILE],
  "phase1-file-length": [FILE],
  "phase1-list-lengths": ["phase1_with_lists_of_unequal_length_is_rejected"],
  "phase1-sum": ["phase1_not_summing_to_the_generator_is_rejected"],
  "phase1-g1-g2": ["phase1_with_g2_coefficients_off_the_g1_ones_is_rejected"],
  "phase1-beta-coefficients": [
    "phase1_with_a_misplaced_beta_coefficient_is_rejected",
  ],
  "phase1-beta-g1-g2": ["phase1_with_beta_g1_off_beta_g2_is_rejected"],
  "phase1-alpha-coefficients": [
    "phase1_with_a_misplaced_alpha_coefficient_is_rejected",
  ],
  "phase1-domain-size": ["phase1_whose_size_is_not_a_power_of_two_is_rejected"],
  "phase1-h-chain": ["phase1_with_a_broken_h_chain_is_rejected"],
  "phase1-lagrange": [
    "phase1_with_a_basis_that_is_not_lagrange_is_rejected",
    "phase1_with_scaled_h_terms_is_rejected",
  ],
  "init-domain": ["phase1_of_another_size_is_refused_at_init"],
  "init-unused-wire": [
    "circuit_with_a_wire_in_no_constraint_is_refused_at_init",
  ],
  "chain-cs-hash": ["chain_under_another_cs_hash_is_rejected"],
  "chain-a-query": [CHAIN_FIXED],
  "chain-b-g1-query": [CHAIN_FIXED],
  "chain-b-g2-query": [CHAIN_FIXED],
  "chain-alpha": [CHAIN_FIXED],
  "chain-beta-g1": [CHAIN_FIXED],
  "chain-beta-g2": [CHAIN_FIXED],
  "chain-gamma": [CHAIN_FIXED],
  "chain-ic": ["tampered_ic_is_rejected", CHAIN_FIXED],
  "chain-h-length": ["changed_query_length_is_rejected_by_the_chain_check"],
  "chain-l-length": ["changed_query_length_is_rejected_by_the_chain_check"],
  "chain-transcript": ["edited_transcript_is_rejected"],
  "chain-infinity": ["record_at_infinity_is_rejected_by_the_chain_check"],
  "chain-proof-of-knowledge": [
    "false_proof_of_knowledge_is_rejected_by_the_chain_check",
  ],
  "chain-delta-link": [
    "delta_without_proof_of_knowledge_is_rejected",
    "delta_moved_by_another_secret_is_rejected_by_the_chain_check",
  ],
  "chain-final-delta": [
    "delta_g1_off_the_last_record_is_rejected_by_the_chain_check",
  ],
  "chain-delta-g1-g2": ["delta_g2_off_delta_g1_is_rejected_by_the_chain_check"],
  "chain-h": ["tampered_h_is_rejected_by_the_chain_check"],
  "chain-l": ["tampered_l_is_rejected_by_the_chain_check"],
  "step-cs-hash": ["step_under_another_cs_hash_is_rejected"],
  "step-count": ["inserted_record_is_rejected_by_the_step_check"],
  "step-prefix": ["earlier_record_rewritten_in_a_step_is_rejected"],
  "step-a-query": [STEP_FIXED],
  "step-b-g1-query": [STEP_FIXED],
  "step-b-g2-query": [STEP_FIXED],
  "step-alpha": [STEP_FIXED],
  "step-beta-g1": [STEP_FIXED],
  "step-beta-g2": [STEP_FIXED],
  "step-gamma": [STEP_FIXED],
  "step-ic": [STEP_FIXED],
  "step-transcript": ["edited_transcript_is_rejected_by_the_step_check"],
  "step-infinity": ["record_at_infinity_is_rejected_by_the_step_check"],
  "step-proof-of-knowledge": [
    "false_proof_of_knowledge_is_rejected_by_the_step_check",
  ],
  "step-delta-link": [
    "delta_moved_by_another_secret_is_rejected_by_the_step_check",
  ],
  "step-record-delta": [
    "delta_g1_off_the_record_is_rejected_by_the_step_check",
  ],
  "step-delta-g1-g2": ["delta_g2_off_delta_g1_is_rejected_by_the_step_check"],
  "step-h": ["tampered_h_is_rejected_by_the_step_check"],
  "step-l": ["tampered_l_is_rejected_by_the_step_check"],
  "merge-length": ["changed_query_length_is_rejected_by_the_step_check"],
  "export-no-contribution": ["export_refuses_parameters_with_no_contribution"],
  "export-gamma-delta": ["export_refuses_gamma_equal_delta"],
  "params-magic": ["parameters_file_with_another_magic_is_rejected"],
  "params-trailing-bytes": ["file_round_trip_then_truncated_file_is_rejected"],
  "verifier-gamma-delta": ["verifier_generator_refuses_gamma_equal_delta"],
  "export-vk-gamma-delta": [
    "command_line_refuses_a_key_whose_gamma_equals_delta",
  ],
};

// The lab's seven plants under their names. Two of them switch off two checks at once.
const LAB = [
  {
    name: "no-proof-of-knowledge",
    off: ["chain-proof-of-knowledge", "chain-delta-link"],
    tests: ["delta_without_proof_of_knowledge_is_rejected"],
  },
  {
    name: "no-L-check-in-chain",
    off: ["chain-l"],
    tests: ["tampered_l_is_rejected_by_the_chain_check"],
  },
  {
    name: "no-transcript-check",
    off: ["chain-transcript"],
    tests: ["edited_transcript_is_rejected"],
  },
  {
    name: "no-prefix-check-in-step",
    off: ["step-count", "step-prefix"],
    tests: ["earlier_record_rewritten_in_a_step_is_rejected"],
  },
  {
    name: "no-IC-check",
    off: ["chain-ic"],
    tests: ["tampered_ic_is_rejected"],
  },
  {
    name: "no-cs-hash-check-in-chain",
    off: ["chain-cs-hash"],
    tests: ["chain_under_another_cs_hash_is_rejected"],
  },
  {
    name: "no-cs-hash-check-in-step",
    off: ["step-cs-hash"],
    tests: ["step_under_another_cs_hash_is_rejected"],
  },
];

const GATES = Object.keys(SINGLE);
const PLANTS = [
  ...LAB,
  ...GATES.map((g) => ({ name: g, off: [g], tests: SINGLE[g] })),
];
const GATE_FN = `
fn plant_on(n: u32) -> bool {
    !std::env::var("HOWL_PLANT").is_ok_and(|s| s.split(',').any(|x| x.parse() == Ok(n)))
}
`;

const sha256 = (text) => createHash("sha256").update(text).digest("hex");
const say = (line) => process.stdout.write(`${line}\n`);

/** Every site of `file` gated, each gate used exactly once over all files (checked by the caller through `seen`). */
function gate(file, original, seen) {
  const cuts = [];
  for (const s of SITES.filter((x) => (x.file ?? CEREMONY) === file)) {
    const of = s.of ?? 1;
    if (original.split(s.find).length - 1 !== of)
      throw new Error(`${file}: expected ${of} of ${JSON.stringify(s.find)}`);
    let at = -1;
    for (let i = 0; i <= (s.nth ?? 0); i++)
      at = original.indexOf(s.find, at + 1);
    const text = s.gated.replace(/@\{([a-z0-9-]+)\}/g, (_, name) => {
      const n = GATES.indexOf(name);
      if (n < 0) throw new Error(`gate ${name} has no plant`);
      if (seen.has(name)) throw new Error(`gate ${name} is placed twice`);
      seen.add(name);
      return `plant_on(${n})`;
    });
    cuts.push({ at, length: s.find.length, text });
  }
  cuts.sort((a, b) => b.at - a.at);
  let out = original;
  for (const c of cuts)
    out = out.slice(0, c.at) + c.text + out.slice(c.at + c.length);
  return out + GATE_FN;
}

// A build folder of its own: a gated binary never replaces the crate's.
const TARGET_DIR =
  process.env.CARGO_TARGET_DIR === undefined
    ? []
    : ["--target-dir", path.join(process.env.CARGO_TARGET_DIR, "plants")];

function cargoTest(cwd, extra, off) {
  const env = { ...process.env };
  delete env.HOWL_PLANT;
  if (off !== undefined) env.HOWL_PLANT = off;
  const r = spawnSync(
    "cargo",
    [
      "test",
      "--release",
      "--offline",
      ...TARGET_DIR,
      "--test",
      "ceremony",
      ...extra,
    ],
    { cwd, env, encoding: "utf8", maxBuffer: 1 << 26 },
  );
  if (r.error) throw new Error(`cannot run cargo: ${r.error.message}`);
  return { status: r.status, out: `${r.stdout}${r.stderr}` };
}

const resultLine = (out) =>
  out.split("\n").find((l) => l.startsWith("test result:")) ??
  "no test result line";

function main() {
  const argv = process.argv.slice(2);
  if (argv.includes("--list")) {
    for (const p of PLANTS)
      say(
        `${p.name.padEnd(30)} ${p.off.join(" + ").padEnd(46)} ${p.tests.join(", ")}`,
      );
    return;
  }
  const onlyAt = argv.indexOf("--only");
  const only = onlyAt < 0 ? undefined : (argv[onlyAt + 1] ?? "").split(",");
  const unknown = (only ?? []).filter((n) => !PLANTS.some((p) => p.name === n));
  if (unknown.length) throw new Error(`unknown plants ${unknown.join(", ")}`);
  const plants = PLANTS.filter(
    (p) => only === undefined || only.includes(p.name),
  );

  const copy = fs.mkdtempSync(path.join(os.tmpdir(), "howl-plants-"));
  let failures = 0;
  try {
    for (const f of ["Cargo.toml", "Cargo.lock", "src", "tests"]) {
      fs.cpSync(path.join(CRATE, f), path.join(copy, f), { recursive: true });
    }
    const files = [...new Set(SITES.map((s) => s.file ?? CEREMONY))];
    const originals = new Map(
      files.map((f) => [f, fs.readFileSync(path.join(copy, f), "utf8")]),
    );
    const seen = new Set();
    for (const f of files)
      fs.writeFileSync(path.join(copy, f), gate(f, originals.get(f), seen));
    const unplaced = GATES.filter((g) => !seen.has(g));
    if (unplaced.length)
      throw new Error(`plants without a gate: ${unplaced.join(", ")}`);

    const control = cargoTest(copy, []);
    say(
      `gated copy, nothing switched off: exit ${control.status}  ${resultLine(control.out)}`,
    );
    if (control.status !== 0) {
      say(control.out.split("\n").slice(-40).join("\n"));
      throw new Error("the gated copy does not pass its own suite");
    }

    for (const p of plants) {
      const off = p.off.map((g) => GATES.indexOf(g)).join(",");
      const r = cargoTest(copy, ["--", "--exact", ...p.tests], off);
      const green = p.tests.filter(
        (t) => !r.out.includes(`test ${t} ... FAILED`),
      );
      const red = r.status !== 0 && green.length === 0;
      const lines = r.out.split("\n");
      const why = lines[lines.findIndex((l) => l.includes("panicked at")) + 1];
      say(
        `plant ${p.name.padEnd(30)} ${red ? "RED  " : "NOT CAUGHT"} ${p.tests.join(", ")}: ${(why ?? "").trim().slice(0, 120)}`,
      );
      if (!red) {
        failures++;
        say(r.out.split("\n").slice(-25).join("\n"));
      }
    }

    for (const f of files) {
      fs.writeFileSync(path.join(copy, f), originals.get(f));
      const restored = sha256(fs.readFileSync(path.join(copy, f), "utf8"));
      const crate = sha256(fs.readFileSync(path.join(CRATE, f), "utf8"));
      const same = restored === sha256(originals.get(f)) && restored === crate;
      say(
        `restored ${f} sha256 ${restored} (${same ? "equal to" : "DIFFERENT FROM"} the crate's file)`,
      );
      if (!same) failures++;
    }
    const green = cargoTest(copy, []);
    say(`after restore: exit ${green.status}  ${resultLine(green.out)}`);
    if (green.status !== 0) failures++;
  } finally {
    fs.rmSync(copy, { recursive: true, force: true });
  }
  if (failures) {
    console.error(`plants: ${failures} problems`);
    process.exit(1);
  }
  say(
    `plants: ${plants.length} plants over ${GATES.length} gated checks, each turned its named tests red`,
  );
}

try {
  main();
} catch (e) {
  console.error(`plants: ${e instanceof Error ? e.message : String(e)}`);
  process.exit(1);
}
