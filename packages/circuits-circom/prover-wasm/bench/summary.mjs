// Medians of the warm proofs per place and worker count, first proofs beside them.
// Usage: node bench/summary.mjs [results.jsonl] [condition]
import { readFileSync } from "node:fs";

const [file = "bench/results.jsonl", condition] = process.argv.slice(2);
const lines = readFileSync(file, "utf8")
  .trim()
  .split("\n")
  .map((l) => JSON.parse(l))
  .filter((l) => !condition || l.condition === condition);
const median = (xs) => {
  const s = [...xs].sort((a, b) => a - b);
  return s.length === 0
    ? null
    : s.length % 2
      ? s[(s.length - 1) / 2]
      : (s[s.length / 2 - 1] + s[s.length / 2]) / 2;
};
const groups = new Map();
for (const l of lines.filter(
  (l) => l.kind === "prove" && l.prove_ms !== undefined,
)) {
  const key =
    l.where === "browser"
      ? `browser ${l.workers} workers (${l.build}, ${l.encoding})`
      : `native ${l.threads} threads (${l.prover}, ${l.encoding})`;
  groups.set(key, [...(groups.get(key) ?? []), l]);
}
for (const [key, ls] of groups) {
  const warm = ls.filter((l) => l.warm);
  const first = ls.filter((l) => !l.warm);
  const steps = Object.keys(warm[0]?.prove_steps_ms ?? {});
  console.log(
    JSON.stringify({
      group: key,
      proofs: ls.length,
      warm_prove_ms: median(warm.map((l) => l.prove_ms)),
      warm_witness_ms: median(
        warm.map((l) => l.witness_ms).filter((x) => x !== undefined),
      ),
      first_prove_ms: median(first.map((l) => l.prove_ms)),
      first_witness_ms: median(
        first.map((l) => l.witness_ms).filter((x) => x !== undefined),
      ),
      warm_steps_ms: Object.fromEntries(
        steps.map((s) => [s, median(warm.map((l) => l.prove_steps_ms[s]))]),
      ),
      peak_rss_mb: median(
        ls
          .map((l) => l.page_renderer_peak_rss_mb)
          .filter((x) => x !== undefined),
      ),
      load_1min: median(ls.map((l) => l.load_before[0])),
      all_verified: ls.every((l) => l.verified !== false),
    }),
  );
}
for (const l of lines.filter(
  (l) => l.kind === "load" && l.where === "browser",
)) {
  console.log(
    JSON.stringify({
      load: `browser ${l.workers} s${l.session}`,
      key_load_ms: l.key_load_ms,
      steps: l.key_load_steps_ms,
      total_ms: l.total_ms,
      load_1min: l.load_before[0],
    }),
  );
}
