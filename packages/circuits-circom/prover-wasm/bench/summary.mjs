// Medians and ranges of the warm proofs per place and thread count, first proofs and key loads beside them.
// Usage: node bench/summary.mjs [results.jsonl] [condition]
import { readFileSync } from "node:fs";

const [file = "bench/results.jsonl", condition] = process.argv.slice(2);
const lines = readFileSync(file, "utf8")
  .trim()
  .split("\n")
  .map((l) => JSON.parse(l))
  .filter((l) => !condition || l.condition === condition);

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
  const warm = proofs.filter((l) => l.warm);
  const first = proofs.filter((l) => !l.warm);
  const loads = ls.filter((l) => l.kind === "load");
  console.log(
    JSON.stringify({
      group,
      warm_proofs: warm.length,
      witness_ms: median(warm, (l) => l.witness_ms),
      prove_ms: median(warm, (l) => l.prove_ms),
      prove_ms_range: range(warm, (l) => l.prove_ms),
      first_witness_ms: median(first, (l) => l.witness_ms),
      first_prove_ms: median(first, (l) => l.prove_ms),
      prove_steps_ms: steps(warm, "prove_steps_ms"),
      renderer_cpu_s: median(warm, (l) => l.renderer_cpu_s),
      key_load_ms: median(loads, (l) => l.key_load_ms),
      key_load_ms_range: range(loads, (l) => l.key_load_ms),
      key_load_steps_ms: steps(loads, "key_load_steps_ms"),
      peak_rss_mb: range(ls, (l) => l.page_renderer_peak_rss_mb)?.[1],
      load_1min_range: range(ls, (l) => l.load_before[0]),
      other_cores_busy: median(warm, (l) => l.other_cores_busy),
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
