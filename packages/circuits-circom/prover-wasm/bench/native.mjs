// The same proof natively: this crate's prover (bench command of howl-prover-bundle) and the shipping CLI
// (howl-circom-prover prove), at one thread count. Every proof verified, one public word changed and refused.
// Usage: node bench/native.mjs --site <dir> --threads 8 [--proofs 4] [--condition ...] [--out bench/results.jsonl]
import { spawnSync } from "node:child_process";
import {
  appendFileSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { cpus, release, tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { parseArgs } from "node:util";
import { loadAverage } from "./proc.mjs";

const { values: args } = parseArgs({
  options: {
    site: { type: "string" },
    threads: { type: "string" },
    proofs: { type: "string", default: "4" },
    condition: { type: "string", default: "under load" },
    out: { type: "string", default: "bench/results.jsonl" },
  },
});
const need = (name) =>
  process.env[name] ??
  (() => {
    throw new Error(`set ${name}`);
  })();
const site = resolve(args.site ?? "");
const manifest = JSON.parse(readFileSync(join(site, "manifest.json"), "utf8"));
const expectedPublic = JSON.parse(
  readFileSync(join(site, "public.json"), "utf8"),
);
const env = { ...process.env, RAYON_NUM_THREADS: args.threads };
const scratch = mkdtempSync(join(tmpdir(), "howl-native-"));
const common = {
  circuit: "withdraw",
  r1cs_sha256: manifest.r1cs_sha256,
  where: "native",
  threads: Number(args.threads),
  condition: args.condition,
  cpu: cpus()[0].model.trim(),
  machine_threads: cpus().length,
  kernel: release(),
};

function run(cmd, argv) {
  const r = spawnSync(cmd, argv, { encoding: "utf8", env, maxBuffer: 1 << 26 });
  if (r.status !== 0)
    throw new Error(
      `${cmd} ${argv[0]} exited ${r.status}: ${r.stderr || r.error}`,
    );
  return r.stdout
    .trim()
    .split("\n")
    .map((l) => JSON.parse(l));
}
const verify = (file) =>
  spawnSync(need("PROVER"), ["verify", join(need("CIRCUIT"), "vk.bin"), file])
    .status === 0;
const checked = (file) => ({
  verified: verify(file),
  public_words_as_expected:
    JSON.stringify(JSON.parse(readFileSync(file, "utf8")).public_inputs) ===
    JSON.stringify(expectedPublic),
});

const lines = [];
try {
  const wtns = join(scratch, "withdraw.wtns");
  const witness = spawnSync(process.execPath, [
    join(need("CIRCUIT"), "withdraw_js/generate_witness.js"),
    join(need("CIRCUIT"), "withdraw_js/withdraw.wasm"),
    join(site, "input.json"),
    wtns,
  ]);
  if (witness.status !== 0)
    throw new Error(`generate_witness.js: ${witness.stderr}`);
  const proof = join(scratch, "proof.json");
  for (const encoding of ["compressed", "uncompressed"]) {
    const load = loadAverage();
    const said = run(need("BUNDLE_TOOL"), [
      "bench",
      join(site, `withdraw.${encoding}.bundle`),
      wtns,
      join(scratch, encoding),
      args.proofs,
    ]);
    for (const line of said) {
      const { step, ms, steps_ms, run: r, threads } = line;
      if (threads !== Number(args.threads))
        throw new Error(
          `asked for ${args.threads} threads, the pool has ${threads}`,
        );
      lines.push({
        kind: step === "load" ? "load" : "prove",
        ...common,
        prover: "prover-wasm crate",
        encoding,
        load_before: load,
        ...(r === undefined
          ? { key_load_ms: ms, key_load_steps_ms: steps_ms }
          : {
              run: r,
              warm: r > 0,
              prove_ms: ms,
              prove_steps_ms: steps_ms,
              ...checked(join(scratch, `${encoding}${r}.json`)),
            }),
      });
    }
  }
  for (let r = 0; r < Number(args.proofs); r++) {
    const load = loadAverage();
    const [said] = run(need("PROVER"), [
      "prove",
      join(need("CIRCUIT"), "withdraw.r1cs"),
      wtns,
      join(need("CIRCUIT"), "pk.bin"),
      proof,
    ]);
    lines.push({
      kind: "prove",
      ...common,
      prover: "howl-circom-prover CLI",
      run: r,
      warm: r > 0,
      load_before: load,
      load_files_ms: said.load_seconds * 1000,
      prove_ms: said.seconds * 1000,
      ...checked(proof),
    });
  }
  const p = JSON.parse(readFileSync(proof, "utf8"));
  p.public_inputs[0] = (BigInt(`0x${p.public_inputs[0]}`) ^ 1n)
    .toString(16)
    .padStart(64, "0");
  writeFileSync(proof, JSON.stringify(p));
  lines.push({
    kind: "reject_check",
    ...common,
    change: "public word 0 with its lowest bit flipped",
    refused: !verify(proof),
  });
} finally {
  rmSync(scratch, { recursive: true });
}
for (const line of lines) {
  appendFileSync(args.out, `${JSON.stringify(line)}\n`);
  console.log(JSON.stringify(line));
}
if (
  lines.some(
    (l) =>
      l.verified === false ||
      l.public_words_as_expected === false ||
      l.refused === false,
  )
)
  throw new Error("a check failed");
