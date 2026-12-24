// Gathers what the steps of scripts/rehearse-sepolia-fork.sh left in the run's work folder into one file:
// the fork, the versions of every program used, each step with its result, time and machine load, every transaction
// with its gas, every proof with its time, what served each read, the refusals and the books.
// Usage: node scripts/fork-run/report.mjs <work dir> <fork-run.json>
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const [work, out] = process.argv.slice(2);
if (!work || !out) {
  console.error("usage: report.mjs <work dir> <fork-run.json>");
  process.exit(2);
}
const json = (name) =>
  existsSync(join(work, name))
    ? JSON.parse(readFileSync(join(work, name), "utf8"))
    : null;
const state = Object.fromEntries(
  readFileSync(join(work, "state.env"), "utf8")
    .split("\n")
    .filter((line) => line.includes("="))
    .map((line) => [
      line.slice(0, line.indexOf("=")),
      line.slice(line.indexOf("=") + 1).replace(/\\(.)/g, "$1"),
    ]),
);
const steps = readFileSync(join(work, "steps.jsonl"), "utf8")
  .split("\n")
  .filter(Boolean)
  .map((line) => JSON.parse(line));
const record =
  state.RECORD && existsSync(state.RECORD)
    ? JSON.parse(readFileSync(state.RECORD, "utf8"))
    : null;
const [launch, browser, wallets] = [
  json("launch.json"),
  json("browser.json"),
  json("wallets.json"),
];

const transactions = [
  ...(launch?.gas ?? []).map((row) => ({ step: "launch", ...row })),
  ...(browser?.actions ?? []).map(
    ({ action, txHash, gasUsed, from, blockNumber, visitor }) => ({
      step: "browser",
      action,
      visitor,
      txHash,
      gasUsed,
      from,
      blockNumber,
    }),
  ),
  ...(browser?.refusals ?? [])
    .filter((r) => r.through === "pool")
    .map((r) => ({
      step: "browser",
      action: `false ${r.false}, refused with ${r.error}`,
      txHash: r.txHash,
      gasUsed: r.gasUsed,
    })),
  ...(wallets?.gas ?? []).map((row) => ({ step: "wallets", ...row })),
];
const failed = steps.find((s) => s.result === "FAIL");
const report = {
  run: {
    result: failed === undefined ? "PASSED" : "FAILED",
    failedStep: failed?.step ?? null,
    plant: browser?.plant || state.PLANT || null,
    finishedAt: new Date().toISOString(),
    chainId: 31337,
    fork: {
      endpoint: state.FORK_URL ?? null,
      block: state.FORK_BLOCK ? Number(state.FORK_BLOCK) : null,
      blockHash: state.FORK_HASH ?? null,
      blockTime: state.FORK_TIME ? Number(state.FORK_TIME) : null,
      hardfork: "prague",
    },
    workDir: work,
  },
  versions: json("versions.json"),
  steps,
  safes: json("safes.json"),
  tokens: json("tokens.json"),
  deployment: record && {
    meta: record.meta,
    contracts: record.contracts,
    governance: record.governance,
  },
  verifiers: json("verifiers.json"),
  relayer: state.RELAYER_ADDRESS ?? null,
  transactions,
  proving: {
    browser: (browser?.proofs ?? []).map(
      ({ circuit, visitor, ms, timings, verified, loadWhenRead, sha256 }) => ({
        circuit,
        visitor,
        ms: Math.round(ms),
        timings,
        verified,
        loadWhenRead,
        sha256,
      }),
    ),
    browserActions: (browser?.actions ?? [])
      .filter((a) => a.ms)
      .map(({ action, ms, load }) => ({ action, ms, load })),
    native: (wallets?.gas ?? [])
      .filter((row) => row.proveMs !== undefined)
      .map(({ step, proveMs }) => ({ step, proveMs })),
  },
  reads: browser?.reads ?? [],
  hostsAskedByEachPage: browser?.hosts ?? {},
  proverFilesFetchedByTheBrowser: browser?.proverFiles ?? [],
  restores: browser?.restores ?? [],
  refusals: browser?.refusals ?? [],
  accounting: json("accounting.json"),
  wallets: wallets && {
    checks: wallets.checks.length,
    poolGiveBalance: json("wallets-balance.json"),
  },
  checks: {
    launch: launch?.checks.length ?? 0,
    accounting: json("accounting.json")?.checks.length ?? 0,
    wallets: wallets?.checks.length ?? 0,
  },
};
writeFileSync(out, `${JSON.stringify(report, null, 2)}\n`);
console.log(
  `  ${transactions.length} transactions, ${report.proving.browser.length} browser proofs, ${report.reads.length} reads; ${out}`,
);
