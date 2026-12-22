// The same proof natively: this crate's prover (bench command of howl-prover-bundle) and the shipping CLI
// (howl-circom-prover prove, a new process per proof), at one thread count. Every proof verified, one public word changed
// and refused.
// Usage: node bench/native.mjs --site <dir> --threads 8 [--proofs 4] [--condition ...] [--out bench/results.jsonl]
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  appendFileSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { cpus, getPriority, release, tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { parseArgs } from "node:util";
import { requireDistinct, requireSharedWork } from "./checks.mjs";
import { loadAverage, runWatched } from "./proc.mjs";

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
const SAMPLE_MS = 5;
const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");
const fileSha256 = (name) => sha256(readFileSync(join(need("CIRCUIT"), name)));
const env = { ...process.env, RAYON_NUM_THREADS: args.threads };
const scratch = mkdtempSync(join(tmpdir(), "howl-native-"));
const common = {
  circuit: "withdraw",
  r1cs_sha256: manifest.r1cs_sha256,
  where: "native",
  threads: Number(args.threads),
  vk_sha256: fileSha256("vk.bin"),
  nice: getPriority(),
  condition: args.condition,
  cpu: cpus()[0].model.trim(),
  machine_threads: cpus().length,
  kernel: release(),
};

const verify = (file) =>
  spawnSync(need("PROVER"), ["verify", join(need("CIRCUIT"), "vk.bin"), file])
    .status === 0;
const checked = (file) => {
  const { proof, public_inputs } = JSON.parse(readFileSync(file, "utf8"));
  return {
    proof_sha256: sha256(proof),
    verified: verify(file),
    public_words_as_expected:
      JSON.stringify(public_inputs) === JSON.stringify(expectedPublic),
  };
};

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
    const bundle = `withdraw.${encoding}.bundle`;
    const said = await runWatched(
      need("BUNDLE_TOOL"),
      ["bench", join(site, bundle), wtns, join(scratch, encoding), args.proofs],
      env,
      SAMPLE_MS,
    );
    if (said.process.os_threads_peak !== Number(args.threads) + 1)
      throw new Error(
        `expected ${args.threads} pool threads and the caller, found ${said.process.os_threads_peak} threads`,
      );
    requireSharedWork(Number(args.threads), said.threadCpuSeconds);
    for (const line of said.lines) {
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
        bundle_sha256: manifest.files[bundle].sha256,
        os_threads_peak: said.process.os_threads_peak,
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
  const pkSha256 = fileSha256("pk.bin");
  for (let r = 0; r < Number(args.proofs); r++) {
    const load = loadAverage();
    const { lines: said, process: used } = await runWatched(
      need("PROVER"),
      [
        "prove",
        join(need("CIRCUIT"), "withdraw.r1cs"),
        wtns,
        join(need("CIRCUIT"), "pk.bin"),
        proof,
      ],
      env,
      SAMPLE_MS,
    );
    lines.push({
      kind: "prove",
      ...common,
      prover: "howl-circom-prover CLI",
      run: r,
      new_process: true,
      pk_sha256: pkSha256,
      load_before: load,
      load_files_ms: said[0].load_seconds * 1000,
      prove_ms: said[0].seconds * 1000,
      ...used,
      ...checked(proof),
    });
  }
  requireDistinct(
    lines.filter((l) => l.kind === "prove").map((l) => l.proof_sha256),
  );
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
