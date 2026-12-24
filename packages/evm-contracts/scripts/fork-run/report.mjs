// Gathers what the steps of scripts/rehearse-sepolia-fork.sh left in the run's work folder into one file:
// the fork, the versions of every program used, each step with its result, time and machine load, every transaction
// with its gas, every proof with its time, what served each read, the refusals and the books.
// Usage: node scripts/fork-run/report.mjs <work dir> <fork-run.json>
// Env: FORK_RUN_RPC, the fork while it still runs: each step's gas is summed over the blocks it mined
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { JsonRpcProvider } from "ethers";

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
      line
        .slice(line.indexOf("=") + 1)
        .replace(/^''$/, "")
        .replace(/\\(.)/g, "$1"),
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
const [launch, browser, paidSend, wallets] = [
  json("launch.json"),
  json("browser.json"),
  json("paid-send.json"),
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
  ...(paidSend === null
    ? []
    : [
        {
          step: "paid-send",
          action: "private send, fee from a note",
          ...paidSend,
        },
      ]),
  ...(wallets?.gas ?? []).map((row) => ({ step: "wallets", ...row })),
];
/** Gas and transactions of the blocks each step mined; left out when the fork no longer answers. */
async function withGas() {
  const chain = new JsonRpcProvider(process.env.FORK_RUN_RPC, undefined, {
    staticNetwork: true,
  });
  try {
    for (const step of steps) {
      // The browser's own steps lie inside the step that started the driver.
      if (step.blocks === undefined || step.step.includes("/")) continue;
      let gasUsed = 0n;
      let count = 0;
      for (let n = step.blocks.after + 1; n <= step.blocks.through; n++) {
        const block = await chain.getBlock(n);
        gasUsed += block.gasUsed;
        count += block.transactions.length;
      }
      step.gasUsed = gasUsed.toString();
      step.transactions = count;
    }
  } catch (cause) {
    console.log(
      `  no gas per step: ${cause instanceof Error ? cause.message : String(cause)}`,
    );
  } finally {
    chain.destroy();
  }
}
if (process.env.FORK_RUN_RPC) await withGas();
const failed = steps.find((s) => s.result === "FAIL");
const report = {
  run: {
    result: failed === undefined ? "PASSED" : "FAILED",
    failedStep: failed?.step ?? null,
    plant: state.PLANT || null,
    notRun: steps
      .filter((s) => s.result === "NOT RUN")
      .map(({ step, reason }) => ({ step, reason })),
    kageOrder: state.KAGE_ORDER ?? null,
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
  nox: {
    route: json("nox.json")?.contracts ?? null,
    mesh: json("mesh.json"),
    paidSend,
    // The paid mesh suite's own lines: its gas by frame and the time of each stage.
    paidSendSuite: existsSync(join(work, "paid-send.out"))
      ? readFileSync(join(work, "paid-send.out"), "utf8")
          .split("\n")
          .filter((line) => /^\[(gas|time)\]/.test(line))
      : null,
  },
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
  restores: [
    ...(browser?.restores ?? []),
    ...(json("restores.json")?.restores ?? []),
  ],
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
