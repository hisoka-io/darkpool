#!/usr/bin/env node
// Replays a ceremony from keys/<name>/transcript.json, the r1cs and the phase-1 file: recomputes the initial
// parameters, verifies each contribution in order against its parameters file, re-exports the keys from the verified
// chain and compares them with pk.bin and vk.bin, then rebuilds the transcript from what it recomputed and refuses any
// field that differs. Nothing is trusted but the pinned phase-1 hashes.
// The tamper-gate record is the one field a replay cannot recompute without a witness: it is printed as a claim, or
// the gate is run again on the re-exported key when --witness is given.
// Prints one line per circuit: REPLAY OK, or REPLAY FAILED with the first step that fails.
// Usage: node scripts/replay.mjs [name...] [--only a,b] [--phase1-dir dir] [--keys dir] [--witness dir]
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { ensurePhase1, PHASE1_SHA256, phase1Name } from "./fetch-phase1.mjs";
import { PKG, sha256File } from "./lib.mjs";
import {
  CONTRIBUTIONS,
  keccakFile,
  keyPaths,
  parseArgs,
  prover,
  rel,
  renderVerifier,
  selectCircuits,
  tamperGate,
  TRANSCRIPT_FORMAT,
  transcriptBody,
} from "./setup.mjs";

const SHA256 = /^[0-9a-f]{64}$/;

/** The gate record has one of the two shapes setup.mjs writes. */
function gateRecorded(c, g) {
  if (g === null || typeof g !== "object") return false;
  if (g.ran === false) return typeof g.reason === "string";
  return (
    g.ran === true &&
    g.words === c.publicWords &&
    SHA256.test(g.witnessSha256 ?? "")
  );
}

/** The first failing step and why, or the tamper-gate line of a chain that replays. */
async function replay(c, keysDir, phase1Dir, witnessDir, tmp) {
  const p = keyPaths(c, keysDir);
  const fail = (step, reason) => ({ step, reason });
  if (!fs.existsSync(p.transcript))
    return fail("transcript", `${rel(p.transcript)} is missing`);
  const t = JSON.parse(fs.readFileSync(p.transcript, "utf8"));
  if (t.format !== TRANSCRIPT_FORMAT || t.circuit !== c.name) {
    return fail(
      "transcript",
      `format ${t.format} for circuit ${t.circuit}, expected ${TRANSCRIPT_FORMAT} for ${c.name}`,
    );
  }

  if (!fs.existsSync(p.r1cs)) return fail("r1cs", `${rel(p.r1cs)} is missing`);
  const r1csSha = sha256File(p.r1cs);
  if (r1csSha !== t.r1cs?.sha256)
    return fail(
      "r1cs",
      `${rel(p.r1cs)} sha256 ${r1csSha}, transcript ${t.r1cs?.sha256}`,
    );

  const exp = Object.keys(PHASE1_SHA256)
    .map(Number)
    .find((e) => phase1Name(e) === t.phase1?.file);
  if (exp === undefined)
    return fail("phase 1", `${t.phase1?.file} is not a pinned phase-1 file`);
  if (PHASE1_SHA256[exp] !== t.phase1.sha256)
    return fail(
      "phase 1",
      `transcript sha256 ${t.phase1.sha256}, pinned ${PHASE1_SHA256[exp]}`,
    );
  let phase1;
  try {
    phase1 = await ensurePhase1(exp, phase1Dir);
  } catch (e) {
    return fail("phase 1", e instanceof Error ? e.message : String(e));
  }

  const start = path.join(tmp, "p0.bin");
  const init = prover(["ceremony", "init", p.r1cs, phase1.file, start]);
  if (init.status !== 0) return fail("initial parameters", init.stderr);
  if (init.json?.cs_hash !== t.cs_hash)
    return fail(
      "initial parameters",
      `recomputed cs_hash ${init.json?.cs_hash}, transcript ${t.cs_hash}`,
    );
  const startSha = sha256File(start);
  if (startSha !== t.initial?.sha256)
    return fail(
      "initial parameters",
      `recomputed sha256 ${startSha}, transcript ${t.initial?.sha256}`,
    );

  if (
    !Array.isArray(t.contributions) ||
    t.contributions.length !== CONTRIBUTIONS
  )
    return fail(
      "contributions",
      `the transcript lists ${t.contributions?.length}, this ceremony has ${CONTRIBUTIONS}`,
    );
  let before = start;
  const hashes = [];
  const paramsSha = [startSha];
  for (const [i, entry] of t.contributions.entries()) {
    const step = `contribution ${i + 1}`;
    const file = p.params[i + 1];
    if (entry?.file !== path.basename(file))
      return fail(
        step,
        `the transcript names ${JSON.stringify(entry?.file)}, expected ${path.basename(file)}`,
      );
    if (!fs.existsSync(file)) return fail(step, `${rel(file)} is missing`);
    const sha = sha256File(file);
    if (sha !== entry.sha256)
      return fail(
        step,
        `${rel(file)} sha256 ${sha}, transcript ${entry.sha256}`,
      );
    const r = prover(["ceremony", "verify-step", before, file]);
    if (r.status !== 0) return fail(step, r.stderr);
    if (r.json?.hash !== entry.hash)
      return fail(
        step,
        `contribution hash ${r.json?.hash}, transcript ${entry.hash}`,
      );
    hashes.push(r.json.hash);
    paramsSha.push(sha);
    before = file;
  }

  const again = { pk: path.join(tmp, "pk.bin"), vk: path.join(tmp, "vk.bin") };
  const exported = prover([
    "ceremony",
    "export",
    p.r1cs,
    phase1.file,
    before,
    again.pk,
    again.vk,
  ]);
  if (exported.status !== 0) return fail("exported keys", exported.stderr);
  for (const k of ["pk", "vk"]) {
    const sha = sha256File(again[k]);
    if (sha !== t.keys?.[k]?.sha256)
      return fail(
        "exported keys",
        `${k}.bin re-exported from the chain has sha256 ${sha}, transcript ${t.keys?.[k]?.sha256}`,
      );
    if (!fs.existsSync(p[k]))
      return fail("exported keys", `${rel(p[k])} is missing`);
    const onDisk = sha256File(p[k]);
    if (onDisk !== sha)
      return fail(
        "exported keys",
        `${rel(p[k])} sha256 ${onDisk}, re-exported from the chain ${sha}`,
      );
  }

  const expected = transcriptBody(c, p, {
    r1csSha,
    phase1,
    domain: init.json.domain,
    csHash: init.json.cs_hash,
    paramsSha,
    hashes,
    pkSha: sha256File(again.pk),
    vkSha: sha256File(again.vk),
    vkHash: keccakFile(again.vk),
  });
  const { tamperGate: claim, ...body } = t;
  for (const k of new Set([...Object.keys(expected), ...Object.keys(body)])) {
    if (JSON.stringify(body[k]) !== JSON.stringify(expected[k]))
      return fail(
        "transcript",
        `field ${k} is ${JSON.stringify(body[k])}, the replayed ceremony gives ${JSON.stringify(expected[k])}`,
      );
  }
  if (!gateRecorded(c, claim))
    return fail("transcript", "the tamperGate record is malformed");
  if (witnessDir === undefined)
    return {
      gate: claim.ran
        ? `tamper gate recorded as run over ${claim.words} words, not replayed (pass --witness)`
        : "tamper gate recorded as NOT RUN",
    };
  const wtns = path.join(witnessDir, `${c.name}.wtns`);
  if (!fs.existsSync(wtns)) return fail("tamper gate", `${wtns} is missing`);
  try {
    const v = renderVerifier(c, again.vk, {
      phase1: phase1.name,
      csHash: init.json.cs_hash,
      r1csSha,
    });
    const g = tamperGate(c, { ...p, pk: again.pk, vk: again.vk }, wtns, v);
    return {
      gate: `tamper gate replayed: ${g.words} words refused natively and under forge`,
    };
  } catch (e) {
    return fail("tamper gate", e instanceof Error ? e.message : String(e));
  }
}

async function main() {
  const opts = parseArgs(
    process.argv.slice(2),
    ["only", "phase1-dir", "keys", "witness"],
    [],
  );
  const keysDir = path.resolve(opts.keys ?? path.join(PKG, "keys"));
  const witnessDir =
    opts.witness === undefined ? undefined : path.resolve(opts.witness);
  const circuits = selectCircuits(opts, opts.keys !== undefined, "--keys");
  if (circuits.length === 0)
    throw new Error(
      "no circuit selected: nothing was replayed (test circuits need --keys)",
    );
  let failed = 0;
  for (const c of circuits) {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "howl-replay-"));
    let out;
    try {
      out = await replay(c, keysDir, opts["phase1-dir"], witnessDir, tmp);
    } catch (e) {
      out = {
        step: "replay",
        reason: e instanceof Error ? e.message : String(e),
      };
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
    if (out.step !== undefined) failed++;
    console.log(
      out.step !== undefined
        ? `REPLAY FAILED ${c.name}: ${out.step}: ${out.reason}`
        : `REPLAY OK ${c.name}; ${out.gate}`,
    );
  }
  if (failed) process.exit(1);
}

main().catch((e) => {
  console.error(`replay: ${e instanceof Error ? e.message : String(e)}`);
  process.exit(1);
});
