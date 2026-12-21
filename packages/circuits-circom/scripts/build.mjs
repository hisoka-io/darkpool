#!/usr/bin/env node
// Compiles every circuit in circuits.json with the pinned circom into build/<name>/ and refuses a circuit whose
// constraint count exceeds its ceiling or whose public word count differs from the manifest. A refused circuit leaves
// no build folder.
// Usage: node scripts/build.mjs [--only name[,name...]] [--circuits file] [--out dir]
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import {
  buildFiles,
  parseArgs,
  PKG,
  r1csProblems,
  readManifest,
  readR1csHeader,
  selectCircuits,
} from "./lib.mjs";

const CIRCOM_VERSION = "2.2.3";
const circom = process.env.CIRCOM ?? path.join(PKG, ".tools", "circom");

function fail(msg) {
  console.error(`build: ${msg}`);
  process.exit(1);
}

function checkCompiler() {
  if (!fs.existsSync(circom)) {
    fail(
      `circom not found at ${circom}: set CIRCOM to a circom ${CIRCOM_VERSION} binary or link one at .tools/circom`,
    );
  }
  const v = spawnSync(circom, ["--version"], { encoding: "utf8" });
  const got = (v.stdout ?? "").trim();
  if (v.status !== 0 || got !== `circom compiler ${CIRCOM_VERSION}`) {
    fail(
      `${circom} reports "${got || v.stderr}", the build is pinned to circom compiler ${CIRCOM_VERSION}`,
    );
  }
}

function countFromLog(log, label) {
  const m = log.match(new RegExp(`^${label}: (\\d+)$`, "m"));
  if (!m) throw new Error(`circom output has no "${label}" line`);
  return Number(m[1]);
}

function compile(c, buildDir) {
  const files = buildFiles(c, buildDir);
  const out = files.dir;
  fs.rmSync(out, { recursive: true, force: true });
  fs.mkdirSync(out, { recursive: true });
  const t0 = process.hrtime.bigint();
  const args = [
    c.main,
    "--prime",
    "bls12381",
    "--O2",
    "--r1cs",
    "--wasm",
    "--sym",
    "-l",
    "circuits/lib",
    "-o",
    out,
  ];
  const run = spawnSync(circom, args, {
    cwd: PKG,
    encoding: "utf8",
    maxBuffer: 1 << 26,
  });
  const seconds = Number(process.hrtime.bigint() - t0) / 1e9;
  const log = `${run.stdout ?? ""}${run.stderr ?? ""}`;
  if (run.status !== 0)
    return { problems: [`circom exited ${run.status}:\n${log.trim()}`] };
  // The witness calculator circom emits is CommonJS; the workspace root is an ES module scope.
  fs.writeFileSync(path.join(out, "package.json"), '{"type":"commonjs"}\n');
  const h = readR1csHeader(fs.readFileSync(files.r1cs));
  const nonLinear = countFromLog(log, "non-linear constraints");
  const linear = countFromLog(log, "linear constraints");
  const problems = r1csProblems(c, h);
  if (nonLinear + linear !== h.nConstraints)
    problems.push(
      `circom reports ${nonLinear} + ${linear} constraints, the r1cs holds ${h.nConstraints}`,
    );
  return {
    nonLinear,
    linear,
    total: h.nConstraints,
    publicWords: h.nPubOut + h.nPubIn,
    wires: h.nWires,
    seconds,
    problems,
  };
}

/** compile, with the build folder removed unless every check passed. */
function build(c, buildDir) {
  let row = { problems: ["the build did not finish"] };
  try {
    row = compile(c, buildDir);
  } catch (e) {
    row = { problems: [e instanceof Error ? e.message : String(e)] };
  } finally {
    if (row.problems.length)
      fs.rmSync(buildFiles(c, buildDir).dir, { recursive: true, force: true });
  }
  return row;
}

function main() {
  const opts = parseArgs(
    process.argv.slice(2),
    ["only", "circuits", "out"],
    [],
  );
  const circuits = selectCircuits(readManifest(opts.circuits), opts.only);
  const buildDir = path.resolve(opts.out ?? path.join(PKG, "build"));
  checkCompiler();
  let refused = 0;
  console.log(
    "circuit               non-linear     linear      total    ceiling  public    wires  seconds  status",
  );
  for (const c of circuits) {
    const r = build(c, buildDir);
    const n = (x, w) => String(x ?? "-").padStart(w);
    const status = r.problems.length
      ? `REFUSED: ${r.problems.join("; ")}`
      : "ok";
    console.log(
      `${c.name.padEnd(20)} ${n(r.nonLinear, 11)} ${n(r.linear, 10)} ${n(r.total, 10)} ${n(c.constraintCeiling, 10)} ${n(r.publicWords, 7)} ${n(r.wires, 8)} ${n(r.seconds?.toFixed(2), 8)}  ${status}`,
    );
    if (r.problems.length) refused++;
  }
  if (refused) fail(`${refused} of ${circuits.length} circuits refused`);
}

try {
  main();
} catch (e) {
  fail(e instanceof Error ? e.message : String(e));
}
