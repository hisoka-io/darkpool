// Medians and ranges per place and thread count: the later proofs of a loaded prover (every proof where each one is a new
// process), the first proof, the key load, and a fresh page up to its first proof.
// Usage: node bench/summary.mjs [results.jsonl] [condition]
import { readFileSync } from "node:fs";
import { requireDistinct } from "./checks.mjs";

const [file = "bench/results.jsonl", condition] = process.argv.slice(2);
const lines = readFileSync(file, "utf8")
  .trim()
  .split("\n")
  .map((l) => JSON.parse(l))
  .filter((l) => !condition || l.condition === condition);

requireDistinct(
  lines.filter((l) => l.kind === "prove").map((l) => l.proof_sha256),
);

const present = (ls, get) => ls.map(get).filter((x) => x !== undefined);
function median(ls, get) {
  const s = present(ls, get).sort((a, b) => a - b);
  if (s.length === 0) return undefined;
  const mid = Math.floor(s.length / 2);
  return Number((s.length % 2 ? s[mid] : (s[mid - 1] + s[mid]) / 2).toFixed(2));
}
function range(ls, get) {
  const s = present(ls, get);
  return s.length === 0
    ? undefined
    : [Math.min(...s), Math.max(...s)].map((x) => Number(x.toFixed(1)));
}
const steps = (ls, field) =>
  Object.fromEntries(
    Object.keys(ls[0]?.[field] ?? {}).map((s) => [
      s,
      median(ls, (l) => l[field][s]),
    ]),
  );
const place = (l) =>
  l.where === "browser"
    ? `browser, ${l.workers} workers (${l.build}, ${l.encoding} key)`
    : `native, ${l.threads} threads (${l.prover}${l.encoding ? `, ${l.encoding} key` : ""})`;

for (const [group, ls] of Map.groupBy(
  lines.filter((l) => l.kind !== "reject_check"),
  place,
)) {
  const proofs = ls.filter((l) => l.kind === "prove");
  const counted = proofs.filter((l) => l.warm || l.new_process);
  const first = proofs.filter((l) => l.warm === false);
  const loads = ls.filter((l) => l.kind === "load");
  const pageToProof = loads
    .filter((l) => l.where === "browser")
    .map(
      (l) => l.total_ms + first.find((p) => p.session === l.session).total_ms,
    );
  console.log(
    JSON.stringify({
      group,
      proofs_counted: counted.length,
      witness_ms: median(counted, (l) => l.witness_ms),
      prove_ms: median(counted, (l) => l.prove_ms),
      prove_ms_range: range(counted, (l) => l.prove_ms),
      first_witness_ms: median(first, (l) => l.witness_ms),
      first_prove_ms: median(first, (l) => l.prove_ms),
      fresh_page_to_first_proof_ms: median(pageToProof, (x) => x),
      fresh_page_to_first_proof_ms_range: range(pageToProof, (x) => x),
      prove_steps_ms: steps(counted, "prove_steps_ms"),
      renderer_cpu_s: median(counted, (l) => l.renderer_cpu_s),
      key_load_ms: median(loads, (l) => l.key_load_ms),
      key_load_ms_range: range(loads, (l) => l.key_load_ms),
      key_load_steps_ms: steps(loads, "key_load_steps_ms"),
      new_process_ms: median(counted, (l) => l.process_ms),
      os_threads_peak: range(ls, (l) => l.os_threads_peak),
      nice: [...new Set(ls.flatMap((l) => l.nice ?? l.worker_nice))],
      peak_rss_mb: range(ls, (l) => l.page_renderer_peak_rss_mb)?.[1],
      load_1min_range: range(ls, (l) => l.load_before[0]),
      other_cores_busy: median(counted, (l) => l.other_cores_busy),
      all_verified: proofs.every((l) => l.verified === true),
    }),
  );
}
const refusals = lines.filter((l) => l.kind === "reject_check");
console.log(
  JSON.stringify({
    changed_public_words: refusals.length,
    refused: refusals.filter((l) => l.refused === true).length,
  }),
);
