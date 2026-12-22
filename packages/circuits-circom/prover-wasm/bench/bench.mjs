// One browser session: a fresh Chromium, one load, one first proof and <warm> more. Every proof is verified by the native
// prover, and the last one is refused with a public word changed.
// Usage: node bench/bench.mjs --site <dir> --workers 8 --session 1 [--encoding compressed] [--warm 3] [--port 19280]
//        [--condition "under load"] [--deadline 300] [--out bench/results.jsonl]
// --workers 1 runs the single-thread build on a page without cross-origin isolation; more run the threaded build.
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  appendFileSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { cpus, release, tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { parseArgs } from "node:util";
import { requireDistinct, requireSharedWork, withDeadline } from "./checks.mjs";
import {
  loadAverage,
  machineBusySeconds,
  memory,
  rendererPids,
  sampleMemory,
  threadCpu,
} from "./proc.mjs";
import { serve } from "./serve.mjs";

const { values: args } = parseArgs({
  options: {
    site: { type: "string" },
    workers: { type: "string" },
    session: { type: "string" },
    encoding: { type: "string", default: "compressed" },
    warm: { type: "string", default: "3" },
    port: { type: "string", default: "19280" },
    condition: { type: "string", default: "under load" },
    deadline: { type: "string", default: "300" },
    out: { type: "string", default: "bench/results.jsonl" },
  },
});
const need = (name) =>
  process.env[name] ??
  (() => {
    throw new Error(`set ${name}`);
  })();
const site = resolve(args.site ?? "");
const workers = Number(args.workers);
if (!(workers >= 1 && Number(args.session) >= 1))
  throw new Error("--workers and --session are required, both at least 1");
const build = workers === 1 ? "single" : "threads";
const poolWorkers = build === "threads" ? workers : 0;
const manifest = JSON.parse(readFileSync(join(site, "manifest.json"), "utf8"));
const bundle = `withdraw.${args.encoding}.bundle`;
const expectedPublic = JSON.parse(
  readFileSync(join(site, "public.json"), "utf8"),
);
const SAMPLE_MS = 100;
const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");

const round = (x, digits = 1) => Number(x.toFixed(digits));
const rounded = (o) =>
  Object.fromEntries(Object.entries(o).map(([k, v]) => [k, round(v)]));

const { chromium } = await import(
  pathToFileURL(join(need("PLAYWRIGHT_CORE"), "index.mjs"))
);
const here = dirname(fileURLToPath(import.meta.url));
const server = await serve({
  port: Number(args.port),
  roots: [here, site],
  isolated: build === "threads",
});

const common = {
  circuit: "withdraw",
  r1cs_sha256: manifest.r1cs_sha256,
  bundle_sha256: manifest.files[bundle].sha256,
  vk_sha256: sha256(readFileSync(join(need("CIRCUIT"), "vk.bin"))),
  prover_wasm_sha256: manifest.files[`pkg/${build}/prover_bg.wasm`].sha256,
  where: "browser",
  workers,
  build,
  encoding: args.encoding,
  session: Number(args.session),
  condition: args.condition,
  cpu: cpus()[0].model.trim(),
  machine_threads: cpus().length,
  kernel: release(),
};

/** Runs work while sampling renderer memory and the machine's CPU time. */
async function observed(pids, work) {
  const load = loadAverage();
  const cpuBefore = threadCpu(pids());
  const busyBefore = machineBusySeconds();
  const stop = sampleMemory(pids(), SAMPLE_MS);
  const start = performance.now();
  const answer = await work();
  const wall = (performance.now() - start) / 1000;
  const peak = stop();
  const busy = machineBusySeconds() - busyBefore;
  const used = [...threadCpu(pids())].map(([tid, t]) => ({
    ...t,
    seconds: t.seconds - (cpuBefore.get(tid)?.seconds ?? 0),
  }));
  const workerThreads = used.filter((t) =>
    t.name.startsWith("DedicatedWorker"),
  );
  const rendererCpu = used.reduce((sum, t) => sum + t.seconds, 0);
  return {
    answer,
    facts: {
      load_before: load,
      worker_os_threads: workerThreads.length,
      worker_os_thread_cpu_s: workerThreads.map((t) => round(t.seconds, 2)),
      worker_nice: [...new Set(workerThreads.map((t) => t.nice))],
      renderer_cpu_s: round(rendererCpu, 2),
      other_cores_busy: round((busy - rendererCpu) / wall, 2),
      page_renderer_peak_rss_mb: round(peak.largestRssKb / 1024),
      page_renderer_vmhwm_since_start_mb: round(memory(pids()).hwmKb / 1024),
      memory_samples: peak.samples,
    },
  };
}

const lines = [];
const proofs = [];
let browser;
try {
  browser = await chromium.launch({
    executablePath: need("CHROMIUM"),
    headless: true,
  });
  common.chromium = browser.version();
  const page = await browser.newPage();
  const crashed = new Promise((_, reject) => {
    page.on("pageerror", (error) =>
      reject(new Error(`the page or a worker crashed: ${error}`)),
    );
  });
  crashed.catch(() => {});
  const ask = (command, options) =>
    withDeadline(
      Promise.race([
        crashed,
        page.evaluate(([c, o]) => call(c, o), [command, options]),
      ]),
      1000 * Number(args.deadline),
      command,
    );
  await page.goto(`http://127.0.0.1:${args.port}/`);
  const pids = () => rendererPids(process.pid);
  const idle = memory(pids());

  const options = {
    build,
    threads: workers,
    bundle: `/${bundle}`,
    sha256: manifest.files[bundle].sha256,
  };
  const load = await observed(pids, () => ask("load", options));
  const { key_load_steps_ms, ...times } = load.answer;
  if (
    times.rayon_threads !== workers ||
    times.workers_started !== poolWorkers ||
    times.cross_origin_isolated !== (build === "threads")
  ) {
    throw new Error(
      `asked for ${workers} workers (${build}), got ${JSON.stringify(times)}`,
    );
  }
  lines.push({
    kind: "load",
    ...common,
    ...load.facts,
    page_renderer_rss_before_mb: round(idle.largestRssKb / 1024),
    ...rounded(
      Object.fromEntries(
        Object.entries(times).filter(([k]) => k.endsWith("_ms")),
      ),
    ),
    key_load_steps_ms: rounded(key_load_steps_ms),
    rayon_threads: times.rayon_threads,
    pool_workers_started: times.workers_started,
    cross_origin_isolated: times.cross_origin_isolated,
    bundle_bytes: manifest.files[bundle].bytes,
    bundle_brotli_bytes: manifest.files[bundle].brotli_bytes,
  });

  for (let run = 0; run <= Number(args.warm); run++) {
    const { answer, facts } = await observed(pids, () => ask("prove"));
    if (facts.worker_os_threads !== poolWorkers + 1) {
      throw new Error(
        `expected ${poolWorkers + 1} worker threads in /proc, found ${facts.worker_os_threads}`,
      );
    }
    requireSharedWork(workers, facts.worker_os_thread_cpu_s);
    lines.push({
      kind: "prove",
      ...common,
      run,
      warm: run > 0,
      ...facts,
      total_ms: round(answer.total_ms),
      witness_ms: round(answer.witness_ms),
      prove_ms: round(answer.prove_ms),
      prove_steps_ms: rounded(answer.prove_steps_ms),
      proof_sha256: sha256(answer.proof),
      public_words_as_expected:
        JSON.stringify(answer.public_inputs) === JSON.stringify(expectedPublic),
    });
    proofs.push(answer);
  }
  requireDistinct(proofs.map((p) => p.proof));
} finally {
  await browser?.close();
  server.close();
}

const scratch = mkdtempSync(join(tmpdir(), "howl-browser-"));
const verifies = ({ proof, public_inputs }) => {
  const file = join(scratch, "proof.json");
  writeFileSync(
    file,
    JSON.stringify({
      format: "howl-groth16-proof-v1",
      curve: "BLS12-381",
      proof,
      public_inputs,
    }),
  );
  const run = spawnSync(
    need("PROVER"),
    ["verify", join(need("CIRCUIT"), "vk.bin"), file],
    { encoding: "utf8" },
  );
  if (run.status !== 0 && run.status !== 1)
    throw new Error(`native verify failed: ${run.stderr || run.error}`);
  return run.status === 0;
};
try {
  lines
    .filter((l) => l.kind === "prove")
    .forEach((line, i) => {
      line.verified = verifies(proofs[i]);
    });
  const last = proofs.at(-1);
  for (const at of [0, last.public_inputs.length - 1]) {
    const public_inputs = last.public_inputs.with(
      at,
      (BigInt(`0x${last.public_inputs[at]}`) ^ 1n)
        .toString(16)
        .padStart(64, "0"),
    );
    lines.push({
      kind: "reject_check",
      ...common,
      change: `public word ${at} with its lowest bit flipped`,
      refused: !verifies({ ...last, public_inputs }),
    });
  }
} finally {
  rmSync(scratch, { recursive: true });
}
for (const line of lines) {
  appendFileSync(args.out, `${JSON.stringify(line)}\n`);
  console.log(JSON.stringify(line));
}
const failed = lines.filter(
  (l) =>
    l.verified === false ||
    l.public_words_as_expected === false ||
    l.refused === false,
);
if (failed.length > 0) throw new Error(`${failed.length} check(s) failed`);
