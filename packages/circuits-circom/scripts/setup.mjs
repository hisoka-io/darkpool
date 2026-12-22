#!/usr/bin/env node
// TEST CEREMONY, TEST KEYS. For every circuit in circuits.json, or those named: finds the pinned phase-1 file for its
// domain, runs a phase-2 ceremony with three contributions made by three separate local processes, verifies the chain,
// exports pk and vk, writes the Solidity verifier with its VK_HASH, runs the tamper gate on the given witness, and
// records keys/<name>/transcript.json and keys/manifest.json.
// --check recomputes every recorded hash and refuses to pass on any difference, naming the file; it also refuses a
// transcript that disagrees with the manifest, a manifest entry circuits.json does not list, and a key the tamper
// gate never ran on.
// Usage: node scripts/setup.mjs [name...] [--only a,b] [--phase1-dir dir] [--witness dir] [--keys dir]
//        [--out-verifiers dir] [--no-gate] [--check]
// A verifier goes to the contracts' verifiers, or to the folder circuits.json names for its circuit ("verifiers");
// --out-verifiers sends all of them to one folder.
// --witness holds one <name>.wtns per circuit: without it a key is made only for a test circuit, or with --no-gate
// (a key --check then refuses). A circuit marked "test" in circuits.json is handled only with both --keys and
// --out-verifiers, so it never lands in the contracts or the package's manifest.
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { ensurePhase1, PHASE1_URL, phase1Exponent } from "./fetch-phase1.mjs";
import {
  BLS12_381_R,
  buildFiles,
  PKG,
  readManifest,
  readR1csHeader,
  sha256File,
  verifierContractName,
} from "./lib.mjs";

export const TRANSCRIPT_FORMAT = "howl-circom-ceremony-transcript-v1";
const MANIFEST_FORMAT = "howl-circom-ceremony-keys-v1";
const LABEL = "TEST CEREMONY, TEST KEYS";
export const CONTRIBUTIONS = 3;
export const NOTE = `${LABEL}: ${CONTRIBUTIONS} contributions by ${CONTRIBUTIONS} local processes of one machine; never deploy beyond a test network`;
const DEFAULT_KEYS = path.join(PKG, "keys");
const DEFAULT_VERIFIERS = path.resolve(
  PKG,
  "..",
  "evm-contracts",
  "contracts",
  "verifiers",
);
const verifiersDirOf = (c, o) =>
  o.verifiersDir ??
  (c.verifiers ? path.join(PKG, c.verifiers) : DEFAULT_VERIFIERS);
const SOLC_VERSION = "0.8.30";
const EVM_VERSION = "prague";
const GATE_TESTS = [
  "test_honest_proof_verifies()",
  "test_every_changed_word_is_refused()",
  "test_every_word_plus_the_order_is_refused()",
];
const VALUED = ["only", "phase1-dir", "witness", "keys", "out-verifiers"];
const FLAGS = ["check", "no-gate"];

const proverBin =
  process.env.HOWL_CIRCOM_PROVER ??
  path.join(PKG, ".tools", "howl-circom-prover");
const cast = process.env.CAST ?? "cast";
const forge = process.env.FORGE ?? "forge";

export const rel = (p) => path.relative(PKG, p);

/** Runs the prover crate: exit status, the JSON report on its last stdout line when there is one, and stderr. */
export function prover(args) {
  const r = spawnSync(proverBin, args, {
    encoding: "utf8",
    maxBuffer: 1 << 26,
  });
  if (r.error) throw new Error(`cannot run ${proverBin}: ${r.error.message}`);
  let json;
  try {
    json = JSON.parse(r.stdout.trim().split("\n").pop());
  } catch {
    json = undefined;
  }
  return {
    status: r.status,
    json,
    stderr: r.stderr.trim().replace(/^howl-circom-prover: /, ""),
  };
}

function proverOk(args, what) {
  const r = prover(args);
  if (r.status !== 0 || r.json === undefined)
    throw new Error(`${what}: exit ${r.status}: ${r.stderr}`);
  return r.json;
}

function run(cmd, args, what) {
  const r = spawnSync(cmd, args, { encoding: "utf8", maxBuffer: 1 << 26 });
  if (r.error)
    throw new Error(`${what}: cannot run ${cmd}: ${r.error.message}`);
  if (r.status !== 0)
    throw new Error(
      `${what}: ${cmd} ${args[0]} exited ${r.status}: ${(r.stderr || r.stdout).trim()}`,
    );
  return r.stdout.trim();
}

export function keccakFile(file) {
  const hex = run(
    cast,
    ["keccak", `0x${fs.readFileSync(file).toString("hex")}`],
    `keccak256 of ${file}`,
  );
  if (!/^0x[0-9a-f]{64}$/.test(hex))
    throw new Error(
      `cast keccak printed ${JSON.stringify(hex)}, not a 32-byte hash`,
    );
  return hex;
}

/** Files of one circuit's ceremony: params[i] holds i contributions. */
export function keyPaths(c, keysDir) {
  const b = buildFiles(c);
  const k = path.join(keysDir, c.name);
  return {
    dir: k,
    r1cs: b.r1cs,
    wasm: b.wasm,
    params: Array.from({ length: CONTRIBUTIONS + 1 }, (_, i) =>
      path.join(k, `p${i}.bin`),
    ),
    pk: path.join(k, "pk.bin"),
    vk: path.join(k, "vk.bin"),
    vkJson: path.join(k, "vk.json"),
    transcript: path.join(k, "transcript.json"),
  };
}

/** Refuses a verifying key that binds nothing: gamma equal to delta, an identity IC point or two equal IC points. */
function assertVk(c, vk) {
  if (vk.neg_gamma_g2 === vk.neg_delta_g2)
    throw new Error(
      `${c.name}: the key's gamma equals delta: a forged proof would verify`,
    );
  if (vk.n_public !== c.publicWords)
    throw new Error(
      `${c.name}: the key has ${vk.n_public} public words, circuits.json ${c.publicWords}`,
    );
  if (vk.ic.some((p) => /^0+$/.test(p)))
    throw new Error(
      `${c.name}: an IC point of the key is the identity: its public word is not bound`,
    );
  if (new Set(vk.ic).size !== vk.ic.length)
    throw new Error(
      `${c.name}: two IC points of the key are equal: their public words can be swapped`,
    );
}

/** The verifier source for vk.bin: the prover crate's contract with the test label and the VK_HASH constant. */
export function renderVerifier(c, vkBin, facts) {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "howl-setup-"));
  try {
    const vkJson = path.join(tmp, "vk.json");
    const sol = path.join(tmp, "verifier.sol");
    const name = verifierContractName(c.name);
    proverOk(["export-vk", vkBin, vkJson], `${c.name} export-vk`);
    const vk = JSON.parse(fs.readFileSync(vkJson, "utf8"));
    assertVk(c, vk);
    vk.provenance = `${LABEL}: phase 2 over Zcash ${facts.phase1} with ${CONTRIBUTIONS} local contributions, cs_hash ${facts.csHash.slice(0, 16)}`;
    const vkText = `${JSON.stringify(vk, null, 2)}\n`;
    fs.writeFileSync(vkJson, vkText);
    proverOk(["verifier", vkJson, name, sol], `${c.name} verifier`);
    const vkHash = keccakFile(vkBin);
    const src = fs.readFileSync(sol, "utf8");
    const pragma = "pragma solidity ^0.8.25;\n";
    const opening = `contract ${name} {\n`;
    if (src.split(pragma).length !== 2 || src.split(opening).length !== 2) {
      throw new Error(
        `${c.name}: the generated verifier does not have exactly one "${pragma.trim()}" and one "${opening.trim()}"`,
      );
    }
    const label = `// ${LABEL} for circuit ${c.name} (r1cs sha256 ${facts.r1csSha}): ${CONTRIBUTIONS} local contributions over Zcash ${facts.phase1}; never deploy beyond a test network.\n`;
    const source = src
      .replace(pragma, `${pragma}\n${label}`)
      .replace(
        opening,
        `${opening}    uint256 constant VK_HASH = ${vkHash};\n`,
      );
    return { name, source, vkHash, vkText };
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

const word = (x) => x.toString(16).padStart(64, "0");

function gateTestSource(contract, proof, words) {
  const lines = words.map((w, i) => `        w[${i}] = 0x${w};`).join("\n");
  return `// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.25;

import {${contract}} from "../src/${contract}.sol";

/// Tamper gate for one key: the honest proof verifies and every public word, changed one at a time, is refused.
contract TamperGateTest {
    uint256 internal constant R = 0x${word(BLS12_381_R)};
    uint256 internal constant N = ${words.length};
    ${contract} internal verifier;

    function setUp() public {
        verifier = new ${contract}();
    }

    function proof() internal pure returns (bytes memory) {
        return hex"${proof}";
    }

    function words() internal pure returns (bytes32[] memory w) {
        w = new bytes32[](N);
${lines}
    }

    function test_honest_proof_verifies() public view {
        require(verifier.verify(proof(), words()), "honest proof refused");
    }

    function test_every_changed_word_is_refused() public view {
        for (uint256 i = 0; i < N; ++i) {
            bytes32[] memory w = words();
            w[i] = bytes32(addmod(uint256(w[i]), 1, R));
            require(!verifier.verify(proof(), w), "changed word accepted");
        }
    }

    function test_every_word_plus_the_order_is_refused() public view {
        for (uint256 i = 0; i < N; ++i) {
            bytes32[] memory w = words();
            w[i] = bytes32(uint256(w[i]) + R);
            require(!verifier.verify(proof(), w), "word plus the order accepted");
        }
    }
}
`;
}

/**
 * Proves the given witness with the new key. The proof must verify, and with any one public word changed it must be
 * refused, by the prover crate and by the generated verifier under forge.
 */
export function tamperGate(c, p, wtns, verifier) {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "howl-gate-"));
  try {
    const proofFile = path.join(tmp, "proof.json");
    proverOk(
      ["prove", p.r1cs, wtns, p.pk, proofFile],
      `${c.name} tamper gate: prove`,
    );
    const honest = prover(["verify", p.vk, proofFile]);
    if (honest.status !== 0 || honest.json?.accepted !== true)
      throw new Error(
        `${c.name} tamper gate: the honest proof does not verify natively`,
      );
    const proof = JSON.parse(fs.readFileSync(proofFile, "utf8"));
    const words = proof.public_inputs;
    if (words.length !== c.publicWords)
      throw new Error(
        `${c.name} tamper gate: the proof has ${words.length} public words, circuits.json ${c.publicWords}`,
      );
    const changedFile = path.join(tmp, "changed.json");
    for (let i = 0; i < words.length; i++) {
      const changed = words.map((w, j) =>
        j === i ? word((BigInt(`0x${w}`) + 1n) % BLS12_381_R) : w,
      );
      fs.writeFileSync(
        changedFile,
        JSON.stringify({ ...proof, public_inputs: changed }),
      );
      const r = prover(["verify", p.vk, changedFile]);
      if (r.status !== 1 || r.json?.accepted !== false) {
        throw new Error(
          `${c.name} tamper gate: public word ${i} was changed and the proof was not refused natively (exit ${r.status}): the key is refused`,
        );
      }
    }
    const root = path.join(tmp, "forge");
    fs.mkdirSync(path.join(root, "src"), { recursive: true });
    fs.mkdirSync(path.join(root, "test"));
    fs.writeFileSync(
      path.join(root, "foundry.toml"),
      `[profile.default]\nsrc = "src"\ntest = "test"\nout = "out"\ncache_path = "cache"\nlibs = []\nsolc_version = "${SOLC_VERSION}"\nevm_version = "${EVM_VERSION}"\noptimizer = true\noptimizer_runs = 200\n`,
    );
    fs.writeFileSync(
      path.join(root, "src", `${verifier.name}.sol`),
      verifier.source,
    );
    fs.writeFileSync(
      path.join(root, "test", "TamperGate.t.sol"),
      gateTestSource(verifier.name, proof.proof, words),
    );
    const f = spawnSync(
      forge,
      ["test", "--offline", "--json", "--root", root],
      { encoding: "utf8", maxBuffer: 1 << 26 },
    );
    if (f.error)
      throw new Error(
        `${c.name} tamper gate: cannot run ${forge}: ${f.error.message}`,
      );
    let results = {};
    try {
      const report = JSON.parse(
        f.stdout.split("\n").find((l) => l.startsWith("{")) ?? "",
      );
      results = Object.values(report)[0]?.test_results ?? {};
    } catch {
      throw new Error(
        `${c.name} tamper gate: forge exited ${f.status} with no report: ${(f.stderr || f.stdout).trim().slice(-600)}`,
      );
    }
    const bad = GATE_TESTS.filter((t) => results[t]?.status !== "Success");
    if (f.status !== 0 || bad.length) {
      const why = bad
        .map(
          (t) =>
            `${t}: ${results[t]?.reason ?? results[t]?.status ?? "did not run"}`,
        )
        .join("; ");
      throw new Error(
        `${c.name} tamper gate: the generated verifier fails under forge (${why}): the key is refused`,
      );
    }
    return { ran: true, words: words.length, witnessSha256: sha256File(wtns) };
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

const HASHED = (p, verifierFile) => ({
  r1cs: p.r1cs,
  wasm: p.wasm,
  ...Object.fromEntries(p.params.map((f, i) => [`params${i}`, f])),
  pk: p.pk,
  vk: p.vk,
  vkJson: p.vkJson,
  transcript: p.transcript,
  verifier: verifierFile,
});

/** The transcript without its tamper-gate record: replay.mjs recomputes every field of it. */
export function transcriptBody(c, p, f) {
  return {
    format: TRANSCRIPT_FORMAT,
    label: NOTE,
    circuit: c.name,
    r1cs: { sha256: f.r1csSha },
    phase1: {
      file: f.phase1.name,
      sha256: f.phase1.sha256,
      url: `${PHASE1_URL}/${f.phase1.name}`,
    },
    domain: f.domain,
    cs_hash: f.csHash,
    initial: { file: path.basename(p.params[0]), sha256: f.paramsSha[0] },
    contributions: f.hashes.map((hash, i) => ({
      hash,
      file: path.basename(p.params[i + 1]),
      sha256: f.paramsSha[i + 1],
    })),
    keys: {
      pk: { file: path.basename(p.pk), sha256: f.pkSha },
      vk: { file: path.basename(p.vk), sha256: f.vkSha },
      vkHash: f.vkHash,
      contract: verifierContractName(c.name),
    },
  };
}

/** Why the tamper gate will not run for this circuit, or undefined when its witness is there. */
function noGateReason(c, o) {
  if (o.noGate) return "--no-gate";
  if (o.witnessDir === undefined) return "no --witness folder given";
  const wtns = path.join(o.witnessDir, `${c.name}.wtns`);
  return fs.existsSync(wtns)
    ? undefined
    : `${c.name}.wtns not in the --witness folder`;
}

async function setup(c, o) {
  const p = keyPaths(c, o.keysDir);
  const skipGate = noGateReason(c, o);
  if (skipGate !== undefined && !c.test && !o.noGate)
    throw new Error(
      `${c.name}: the tamper gate cannot run (${skipGate}): pass --witness <folder with ${c.name}.wtns>, or --no-gate for a key that setup --check refuses`,
    );
  for (const k of ["r1cs", "wasm"]) {
    if (!fs.existsSync(p[k]))
      throw new Error(
        `${c.name}: ${rel(p[k])} is missing; run the build first`,
      );
  }
  const h = readR1csHeader(fs.readFileSync(p.r1cs));
  const nPublic = h.nPubOut + h.nPubIn;
  if (nPublic !== c.publicWords)
    throw new Error(
      `${c.name}: the r1cs has ${nPublic} public words, circuits.json ${c.publicWords}`,
    );
  const phase1 = await ensurePhase1(
    phase1Exponent(h.nConstraints, nPublic),
    o.phase1Dir,
  );
  fs.mkdirSync(p.dir, { recursive: true });
  fs.mkdirSync(verifiersDirOf(c, o), { recursive: true });
  const seconds = {};
  const timed = (key, f) => {
    const t0 = process.hrtime.bigint();
    const out = f();
    seconds[key] =
      (seconds[key] ?? 0) + Number(process.hrtime.bigint() - t0) / 1e9;
    return out;
  };

  const init = timed("init", () =>
    proverOk(
      ["ceremony", "init", p.r1cs, phase1.file, p.params[0]],
      `${c.name} init`,
    ),
  );
  if (init.domain !== 2 ** phase1.exp)
    throw new Error(
      `${c.name}: init used a domain of ${init.domain}, expected 2^${phase1.exp}`,
    );
  const contributions = [];
  for (let i = 1; i <= CONTRIBUTIONS; i++) {
    const made = timed("contribute", () =>
      proverOk(
        ["ceremony", "contribute", p.params[i - 1], p.params[i]],
        `${c.name} contribution ${i}`,
      ),
    );
    const step = timed("verifyStep", () =>
      proverOk(
        ["ceremony", "verify-step", p.params[i - 1], p.params[i]],
        `${c.name} step ${i}`,
      ),
    );
    if (made.index !== i || step.index !== i || step.hash !== made.hash)
      throw new Error(
        `${c.name}: step ${i} verified another contribution than the one made`,
      );
    contributions.push({
      hash: made.hash,
      file: path.basename(p.params[i]),
      sha256: sha256File(p.params[i]),
    });
  }
  const last = p.params[CONTRIBUTIONS];
  const exported = timed("export", () =>
    proverOk(
      ["ceremony", "export", p.r1cs, phase1.file, last, p.pk, p.vk],
      `${c.name} export`,
    ),
  );
  const hashes = contributions.map((x) => x.hash);
  if (
    exported.cs_hash !== init.cs_hash ||
    JSON.stringify(exported.contributions) !== JSON.stringify(hashes) ||
    exported.gamma_equals_delta !== false
  ) {
    throw new Error(
      `${c.name}: the exported chain is not the chain that was run`,
    );
  }

  const r1csSha = sha256File(p.r1cs);
  let v;
  let gate;
  try {
    v = renderVerifier(c, p.vk, {
      phase1: phase1.name,
      csHash: init.cs_hash,
      r1csSha,
    });
    gate =
      skipGate === undefined
        ? timed("gate", () =>
            tamperGate(c, p, path.join(o.witnessDir, `${c.name}.wtns`), v),
          )
        : { ran: false, reason: skipGate };
  } catch (e) {
    // A refused key leaves no pk.bin or vk.bin behind.
    fs.rmSync(p.pk, { force: true });
    fs.rmSync(p.vk, { force: true });
    throw e;
  }
  const verifierFile = path.join(verifiersDirOf(c, o), `${v.name}.sol`);
  fs.writeFileSync(p.vkJson, v.vkText);
  fs.writeFileSync(verifierFile, v.source);

  const transcript = {
    ...transcriptBody(c, p, {
      r1csSha,
      phase1,
      domain: init.domain,
      csHash: init.cs_hash,
      paramsSha: [
        sha256File(p.params[0]),
        ...contributions.map((x) => x.sha256),
      ],
      hashes,
      pkSha: sha256File(p.pk),
      vkSha: sha256File(p.vk),
      vkHash: v.vkHash,
    }),
    tamperGate: gate,
  };
  fs.writeFileSync(p.transcript, `${JSON.stringify(transcript, null, 2)}\n`);

  const entry = {
    contract: v.name,
    publicWords: c.publicWords,
    vkHash: v.vkHash,
    phase1: transcript.phase1.file,
    tamperGate: gate.ran,
    files: {},
  };
  for (const [k, file] of Object.entries(HASHED(p, verifierFile)))
    entry.files[k] = { path: rel(file), sha256: sha256File(file) };
  const times = Object.entries(seconds)
    .map(([k, s]) => `${k} ${s.toFixed(2)}s`)
    .join(", ");
  const gateText = gate.ran
    ? `tamper gate: ${gate.words} words refused natively and under forge`
    : `tamper gate NOT RUN (${gate.reason})`;
  console.log(
    `${c.name.padEnd(20)} ${phase1.name} (${phase1.from === "disk" ? "on disk" : "downloaded"}), ${CONTRIBUTIONS} contributions, ${v.name} VK_HASH ${v.vkHash}`,
  );
  console.log(
    `${"".padEnd(20)} ${gateText}; ${times}; pk ${fs.statSync(p.pk).size} bytes, parameters ${fs.statSync(last).size} bytes`,
  );
  return entry;
}

function check(c, entry, o) {
  if (!entry) return [`${c.name}: not in the key manifest`];
  const problems = [];
  const p = keyPaths(c, o.keysDir);
  const verifierFile = path.join(
    verifiersDirOf(c, o),
    `${verifierContractName(c.name)}.sol`,
  );
  if (entry.publicWords !== c.publicWords)
    problems.push(
      `${c.name}: manifest has ${entry.publicWords} public words, circuits.json ${c.publicWords}`,
    );
  let complete = true;
  for (const [k, file] of Object.entries(HASHED(p, verifierFile))) {
    const want = entry.files?.[k];
    if (!want || want.path !== rel(file)) {
      problems.push(
        `${c.name}: ${k} recorded at ${want?.path}, expected ${rel(file)}`,
      );
      complete = false;
    } else if (!fs.existsSync(file)) {
      problems.push(`${c.name}: ${want.path} is missing`);
      complete = false;
    } else {
      const got = sha256File(file);
      if (got !== want.sha256)
        problems.push(
          `${c.name}: ${want.path} sha256 ${got}, manifest ${want.sha256}`,
        );
    }
  }
  if (!complete) return problems;
  try {
    const t = JSON.parse(fs.readFileSync(p.transcript, "utf8"));
    const bound = [
      ["label", t.label, NOTE],
      ["keys.vkHash", t.keys?.vkHash, entry.vkHash],
      ["keys.contract", t.keys?.contract, entry.contract],
      ["phase1.file", t.phase1?.file, entry.phase1],
      ["tamperGate.ran", t.tamperGate?.ran, entry.tamperGate],
      ["r1cs.sha256", t.r1cs?.sha256, entry.files.r1cs.sha256],
      ["initial.sha256", t.initial?.sha256, entry.files.params0.sha256],
      ["contributions.length", t.contributions?.length, CONTRIBUTIONS],
      ...Array.from({ length: CONTRIBUTIONS }, (_, i) => [
        `contributions[${i}].sha256`,
        t.contributions?.[i]?.sha256,
        entry.files[`params${i + 1}`].sha256,
      ]),
      ["keys.pk.sha256", t.keys?.pk?.sha256, entry.files.pk.sha256],
      ["keys.vk.sha256", t.keys?.vk?.sha256, entry.files.vk.sha256],
    ];
    for (const [k, got, want] of bound) {
      if (got !== want)
        problems.push(
          `${c.name}: ${rel(p.transcript)} ${k} is ${JSON.stringify(got)}, the manifest and this setup give ${JSON.stringify(want)}`,
        );
    }
    if (entry.contract !== verifierContractName(c.name))
      problems.push(
        `${c.name}: manifest contract ${JSON.stringify(entry.contract)}, expected ${verifierContractName(c.name)}`,
      );
    if (!c.test && entry.tamperGate !== true)
      problems.push(
        `${c.name}: the tamper gate never ran on this key: run setup again with --witness`,
      );
    const v = renderVerifier(c, p.vk, {
      phase1: t.phase1.file,
      csHash: t.cs_hash,
      r1csSha: sha256File(p.r1cs),
    });
    if (v.vkHash !== entry.vkHash)
      problems.push(
        `${c.name}: keccak256(vk.bin) ${v.vkHash}, manifest ${entry.vkHash}`,
      );
    if (v.source !== fs.readFileSync(verifierFile, "utf8"))
      problems.push(
        `${c.name}: ${rel(verifierFile)} differs from the verifier regenerated from vk.bin`,
      );
  } catch (e) {
    problems.push(
      `${c.name}: the verifier cannot be regenerated from ${rel(p.vk)} and ${rel(p.transcript)}: ${e instanceof Error ? e.message : String(e)}`,
    );
  }
  return problems;
}

/** Circuit names (positional or --only), `--key value` options and `--flag` switches. */
export function parseArgs(argv, valued, flags) {
  const opts = { names: [] };
  for (let i = 0; i < argv.length; i++) {
    const k = argv[i].replace(/^--/, "");
    if (!argv[i].startsWith("--")) {
      opts.names.push(argv[i]);
    } else if (valued.includes(k)) {
      if (i + 1 >= argv.length) throw new Error(`${argv[i]} needs a value`);
      opts[k] = argv[++i];
    } else if (flags.includes(k)) {
      opts[k] = true;
    } else {
      throw new Error(
        `unknown argument ${argv[i]} (options: ${[...valued, ...flags].map((x) => `--${x}`).join(" ")})`,
      );
    }
  }
  if (opts.only !== undefined) opts.names.push(...opts.only.split(","));
  return opts;
}

/** The named circuits, or all of them; test circuits only when `scratch` (the options named by `needs` are given). */
export function selectCircuits(opts, scratch, needs) {
  const all = readManifest();
  const unknown = opts.names.filter((n) => !all.some((c) => c.name === n));
  if (unknown.length)
    throw new Error(`${unknown.join(", ")}: not in circuits.json`);
  const named = opts.names.length
    ? all.filter((c) => opts.names.includes(c.name))
    : all;
  for (const c of named.filter((x) => x.test && !scratch)) {
    console.log(
      `${c.name.padEnd(20)} skipped: a test circuit is handled only with ${needs}`,
    );
  }
  return named.filter((c) => !c.test || scratch);
}

async function main() {
  const opts = parseArgs(process.argv.slice(2), VALUED, FLAGS);
  const o = {
    keysDir: path.resolve(opts.keys ?? DEFAULT_KEYS),
    verifiersDir: opts["out-verifiers"] && path.resolve(opts["out-verifiers"]),
    phase1Dir: opts["phase1-dir"],
    witnessDir:
      opts.witness === undefined ? undefined : path.resolve(opts.witness),
    noGate: opts["no-gate"] === true,
  };
  if (
    o.witnessDir !== undefined &&
    !fs.statSync(o.witnessDir, { throwIfNoEntry: false })?.isDirectory()
  )
    throw new Error(`--witness ${o.witnessDir} is not a folder`);
  const circuits = selectCircuits(
    opts,
    opts.keys !== undefined && opts["out-verifiers"] !== undefined,
    "both --keys and --out-verifiers",
  );
  if (circuits.length === 0)
    throw new Error(
      "no circuit selected: nothing was set up or checked (test circuits need both --keys and --out-verifiers)",
    );
  for (const c of circuits.filter((x) => x.verifiers && !o.verifiersDir))
    if (!fs.existsSync(verifiersDirOf(c, o)))
      throw new Error(
        `${c.name}: the verifier folder ${c.verifiers} of circuits.json does not exist`,
      );
  const manifestFile = path.join(o.keysDir, "manifest.json");
  if (opts.check && !fs.existsSync(manifestFile))
    throw new Error(`check refused: ${manifestFile} is missing`);
  const manifest = fs.existsSync(manifestFile)
    ? JSON.parse(fs.readFileSync(manifestFile, "utf8"))
    : { format: MANIFEST_FORMAT, note: NOTE, circuits: {} };
  if (manifest.format !== MANIFEST_FORMAT) {
    throw new Error(
      `${manifestFile}: format ${manifest.format}, expected ${MANIFEST_FORMAT}: another setup wrote it; move it away or pass --keys`,
    );
  }
  if (opts.check) {
    const problems = circuits.flatMap((c) =>
      check(c, manifest.circuits[c.name], o),
    );
    if (opts.names.length === 0) {
      for (const name of Object.keys(manifest.circuits)) {
        if (!circuits.some((c) => c.name === name))
          problems.push(
            `${name}: in the key manifest, not among the circuits this run selects from circuits.json`,
          );
      }
    }
    if (problems.length)
      throw new Error(`check refused:\n  ${problems.join("\n  ")}`);
    console.log(
      `setup --check: ${circuits.length} circuits match ${rel(manifestFile)}`,
    );
    return;
  }
  for (const c of circuits) {
    manifest.circuits[c.name] = await setup(c, o);
    manifest.circuits = Object.fromEntries(
      Object.entries(manifest.circuits).sort(([a], [b]) => a.localeCompare(b)),
    );
    fs.writeFileSync(manifestFile, `${JSON.stringify(manifest, null, 2)}\n`);
  }
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  main().catch((e) => {
    console.error(`setup: ${e instanceof Error ? e.message : String(e)}`);
    process.exit(1);
  });
}
