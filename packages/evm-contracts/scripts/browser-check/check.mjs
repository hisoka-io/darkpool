// The browser prover against the chain: a page with two wallets proves keystore_register, deposit, split, join,
// transfer and withdraw in headless Chromium, once on a cross-origin isolated page with 8 threads and once on a plain
// page with one. Every proof is sent to its generated Solidity verifier, the pool takes the shield, the send and the
// withdraw, and a flipped proof byte and a changed word are refused by the page, the verifier and the pool. A first
// visit that proves at once must show the server the same requests at the same pace as one that proves nothing.
// Run by scripts/browser-check/run.sh, which lists the settings.
import { createHash, randomBytes } from "node:crypto";
import {
  createReadStream,
  existsSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { createServer } from "node:http";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, extname, join, normalize, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { parseArgs } from "node:util";
import { Contract, Interface, JsonRpcProvider, getAddress } from "ethers";
import {
  requireDistinct,
  requireSharedWork,
  withDeadline,
} from "../../../circuits-circom/prover-wasm/bench/checks.mjs";
import {
  loadAverage,
  rendererPids,
  sampleMemory,
  threadCpu,
} from "../../../circuits-circom/prover-wasm/bench/proc.mjs";

const { values: args } = parseArgs({
  options: {
    site: { type: "string" },
    rpc: { type: "string" },
    pool: { type: "string" },
    port: { type: "string", default: "19230" },
    threads: { type: "string", default: "8,1" },
    warm: { type: "string", default: "3" },
    deadline: { type: "string", default: "600" },
    out: { type: "string" },
  },
});
const need = (name) => {
  const value = process.env[name];
  if (!value) throw new Error(`set ${name}; run.sh says to what`);
  return value;
};
for (const flag of ["site", "rpc", "pool", "out"])
  if (!args[flag]) throw new Error(`--${flag} is required`);
const port = Number(args.port);
if (!(port >= 19220 && port <= 19259))
  throw new Error(`port ${port} is outside 19220 to 19259`);

const here = dirname(fileURLToPath(import.meta.url));
const wallets = join(here, "../../../wallets");
const site = resolve(args.site);
const manifest = JSON.parse(readFileSync(join(site, "manifest.json"), "utf8"));
const sizes = JSON.parse(readFileSync(join(site, "sizes.json"), "utf8"));
const pool = JSON.parse(readFileSync(args.pool, "utf8"));
const provider = new JsonRpcProvider(args.rpc, undefined, { cacheTimeout: -1 });

const SHIELD = 1000n * 10n ** 18n;
const SPLIT = 300n * 10n ** 18n;
const SEND = 400n * 10n ** 18n;
const WITHDRAW = 150n * 10n ** 18n;
const CIRCUITS = [
  "keystore_register",
  "deposit",
  "split",
  "join",
  "transfer",
  "withdraw",
];
const LARGEST = "join";
/** The pool's call of each statement, and the word the check raises by one. */
const POOL_CALLS = {
  deposit: { call: "deposit", word: 5 },
  transfer: { call: "privateTransfer", word: 8 },
  withdraw: { call: "withdraw", word: 7 },
};
const FLIPPED_BYTES = [40, 300, 500];
const SAMPLE_MS = 100;
const DEADLINE_MS = 5_000;
/** The action of a first visit: none, the smallest circuit and the largest. */
const FIRST_ACTIONS = ["none", "deposit", LARGEST];
/** The pace of the key files on a first visit, so that the download outlasts a proof. */
const FIRST_VISIT_BYTES_PER_SECOND = 12e6;
const PACE_STEP_MS = 20;
/** How much longer than on a visit without an action the server may wait for the next request. */
const PAUSE_MARGIN_MS = 1_000;
const TYPES = {
  ".html": "text/html",
  ".js": "text/javascript",
  ".wasm": "application/wasm",
  ".json": "application/json",
};

const round = (x, digits = 0) => Number(x.toFixed(digits));
const median = (xs) => xs.toSorted((a, b) => a - b)[Math.floor(xs.length / 2)];
const checks = [];
function check(label, got, want) {
  if (String(got) !== String(want))
    throw new Error(`${label}: got ${String(got)}, want ${String(want)}`);
  checks.push(label);
  console.log(`    ok  ${label}: ${String(got)}`);
}

const verifierAbi = new Interface([
  "function verify(bytes proof, bytes32[] publicInputs) view returns (bool)",
]);
const poolAbi = new Interface(
  JSON.parse(
    readFileSync(
      join(here, "../../artifacts/contracts/DarkPool.sol/DarkPool.json"),
      "utf8",
    ),
  ).abi,
);
const token = new Contract(
  pool.token,
  ["function balanceOf(address) view returns (uint256)"],
  provider,
);

const flipped = (hex, at) => {
  const bytes = Buffer.from(hex.slice(2), "hex");
  bytes[at] ^= 1;
  return `0x${bytes.toString("hex")}`;
};
const raised = (words, at) =>
  words.map((w, i) =>
    i === at ? `0x${(BigInt(w) + 1n).toString(16).padStart(64, "0")}` : w,
  );

/** "true" or "false" as the verifier answers, "reverts" when the call fails. */
async function verifierSays(circuit, proof, words) {
  const verifier = new Contract(pool.verifiers[circuit], verifierAbi, provider);
  try {
    return String(await verifier.verify(proof, words));
  } catch {
    return "reverts";
  }
}

/** "passes", or the error the pool reverts the call with. */
async function poolSays(call) {
  try {
    await provider.call(call);
    return "passes";
  } catch (error) {
    const data = error?.data ?? error?.info?.error?.data;
    let name = null;
    try {
      name = typeof data === "string" ? poolAbi.parseError(data)?.name : null;
    } catch {
      name = null;
    }
    return `reverts ${name ?? "without an error of the pool"}`;
  }
}

function bundlePage(dir) {
  const esbuild = createRequire(join(wallets, "package.json"))("esbuild");
  esbuild.buildSync({
    entryPoints: [join(here, "page.ts")],
    bundle: true,
    platform: "browser",
    format: "esm",
    target: "es2022",
    outfile: join(dir, "page.js"),
    logLevel: "warning",
    alias: {
      // The client without its command line, which reads files.
      "@hisoka/wallet-runtime/client": join(
        here,
        "../../../wallet-runtime/src/client/client.ts",
      ),
      util: join(wallets, "browser-shims/util.js"),
      tty: join(wallets, "browser-shims/tty.js"),
    },
    inject: [join(wallets, "browser-shims/globals.js")],
  });
  writeFileSync(
    join(dir, "index.html"),
    '<!doctype html><meta charset="utf-8"><title>Howl browser prover check</title><script type="module" src="page.js"></script>\n',
  );
}

async function serve(pageDir, isolated) {
  const asked = [];
  /** While `on`, key files are sent at a set pace and `sent` notes when each was asked for and fully written. */
  const paced = { on: false, sent: [] };
  const server = createServer((request, response) => {
    const path = normalize(
      new URL(request.url, "http://127.0.0.1").pathname,
    ).replace(/^\/$/, "/index.html");
    const file = path.startsWith("/prover/")
      ? join(site, path.slice("/prover/".length))
      : join(pageDir, path);
    if (path.includes("..") || !existsSync(file)) {
      response.writeHead(404).end();
      return;
    }
    asked.push(path);
    const headers = {
      "content-type": TYPES[extname(file)] ?? "application/octet-stream",
      "cache-control": "no-store",
    };
    if (isolated) {
      headers["cross-origin-opener-policy"] = "same-origin";
      headers["cross-origin-embedder-policy"] = "require-corp";
    }
    response.writeHead(200, headers);
    if (!(paced.on && path.startsWith("/prover/keys/"))) {
      createReadStream(file).pipe(response);
      return;
    }
    const row = { path, askedAt: Date.now(), endedAt: null };
    paced.sent.push(row);
    const body = readFileSync(file);
    const step = Math.ceil(
      (FIRST_VISIT_BYTES_PER_SECOND * PACE_STEP_MS) / 1000,
    );
    let at = 0;
    const send = () => {
      if (at >= body.length) {
        response.end(() => (row.endedAt = Date.now()));
        return;
      }
      const drained = response.write(body.subarray(at, at + step));
      at += step;
      if (drained) setTimeout(send, PACE_STEP_MS);
      else response.once("drain", () => setTimeout(send, PACE_STEP_MS));
    };
    send();
  });
  await new Promise((done, failed) => {
    server.once("error", failed);
    server.listen(port, "127.0.0.1", done);
  });
  return { server, asked, paced };
}

const { chromium } = await import(
  pathToFileURL(join(need("PLAYWRIGHT_CORE"), "index.mjs"))
);

async function session(threads, pageDir) {
  const isolated = threads > 1;
  const { server, asked, paced } = await serve(pageDir, isolated);
  const browser = await chromium.launch({
    executablePath: need("CHROMIUM"),
    headless: true,
  });
  const pids = () => rendererPids(process.pid);
  const report = { threads, chromium: browser.version(), circuits: {} };
  try {
    const context = await browser.newContext();
    const open = async () => {
      const page = await context.newPage();
      const crashed = new Promise((_, reject) =>
        page.on("pageerror", (error) =>
          reject(new Error(`the page or a worker failed: ${error}`)),
        ),
      );
      crashed.catch(() => undefined);
      await page.goto(`http://127.0.0.1:${port}/`);
      await page.waitForFunction(() => "howlCheck" in globalThis);
      const ask = (step, ...given) =>
        withDeadline(
          Promise.race([
            crashed,
            page.evaluate(
              ([s, g]) => globalThis.howlCheck[s](...g),
              [step, given],
            ),
          ]),
          1000 * Number(args.deadline),
          step,
        );
      return { page, ask };
    };
    const setup = {
      rpc: args.rpc,
      config: pool.config,
      token: pool.token,
      alice: pool.alice,
      bob: pool.bob,
      files: "/prover",
      manifest,
      threads,
    };
    const { page, ask } = await open();
    const stopMemory = sampleMemory(pids(), SAMPLE_MS);

    console.log(
      `  1. a fresh page, ${threads} thread${threads > 1 ? "s" : ""}`,
    );
    const started = await ask("start", setup);
    check("cross-origin isolated", started.isolated, isolated);
    check("where the prover runs", started.runsOn, "device");
    const warm = await ask("warmUp");
    const ready = (await ask("progress")).find((p) => p.stage === "ready");
    check("build", ready.build, isolated ? "threads" : "single");
    check("threads of the prover", ready.threads, threads);
    const keyFiles = manifest.circuits.flatMap((c) =>
      [c.calculator, c.vk, c.bundle].map((f) => `/prover/${f.path}`),
    );
    check(
      "key files fetched, in the manifest's order",
      asked.filter((p) => p.startsWith("/prover/keys/")).join(" "),
      keyFiles.join(" "),
    );
    const downloaded = (await ask("progress")).findLast(
      (p) => p.stage === "download",
    );
    check(
      "bytes fetched of bytes expected",
      downloaded.loaded,
      downloaded.total,
    );
    report.firstVisit = {
      warmUpMs: round(warm.ms),
      fetchedBytes: downloaded.total,
    };

    console.log(
      "  2. the wallets' actions, each landed by the pool or its keystore",
    );
    const fresh = getAddress(`0x${randomBytes(20).toString("hex")}`);
    const landed = {};
    landed.keystore_register = await ask("register");
    landed.deposit = await ask("shield", SHIELD.toString());
    landed.split = await ask(
      "split",
      landed.deposit.minted[0].leaf,
      SPLIT.toString(),
    );
    landed.join = await ask(
      "join",
      landed.split.minted[0].leaf,
      landed.split.minted[1].leaf,
    );
    landed.transfer = await ask(
      "send",
      landed.join.minted[0].leaf,
      SEND.toString(),
    );
    landed.withdraw = await ask(
      "withdraw",
      landed.transfer.payment,
      WITHDRAW.toString(),
      fresh,
    );
    for (const circuit of CIRCUITS) {
      const receipt = await provider.getTransactionReceipt(
        landed[circuit].txHash,
      );
      check(`${circuit}: status of the mined transaction`, receipt?.status, 1);
    }
    check(
      "tokens at the fresh address",
      await token.balanceOf(fresh),
      WITHDRAW,
    );
    check(
      "tokens in the pool",
      await token.balanceOf(pool.config.pool),
      SHIELD - WITHDRAW,
    );
    check(
      "Alice's notes",
      (await ask("unspent", "alice")).join(" "),
      SHIELD - SEND,
    );
    check(
      "Bob's notes",
      (await ask("unspent", "bob")).join(" "),
      SEND - WITHDRAW,
    );

    console.log(
      "  3. every proof at its Solidity verifier and at the page's own",
    );
    const first = await ask("proofs");
    check(
      "circuits proved",
      first.map((p) => p.circuit).join(" "),
      CIRCUITS.join(" "),
    );
    for (const p of first) {
      const words = p.publicInputs;
      check(
        `${p.circuit}: Solidity verifier on the proof`,
        await verifierSays(p.circuit, p.proof, words),
        "true",
      );
      check(
        `${p.circuit}: page's verifier on the proof`,
        await ask("verify", p.circuit, p.proof, words),
        true,
      );
      for (const at of FLIPPED_BYTES) {
        const said = await verifierSays(p.circuit, flipped(p.proof, at), words);
        check(
          `${p.circuit}: Solidity verifier refuses proof byte ${at} flipped (${said})`,
          said !== "true",
          true,
        );
        check(
          `${p.circuit}: page's verifier on proof byte ${at} flipped`,
          await ask("verify", p.circuit, flipped(p.proof, at), words),
          false,
        );
      }
      for (const at of [0, words.length - 1]) {
        check(
          `${p.circuit}: Solidity verifier on word ${at} raised by one`,
          await verifierSays(p.circuit, p.proof, raised(words, at)),
          "false",
        );
        check(
          `${p.circuit}: page's verifier on word ${at} raised by one`,
          await ask("verify", p.circuit, p.proof, raised(words, at)),
          false,
        );
      }
      report.circuits[p.circuit] = {
        gasUsed: landed[p.circuit].gasUsed,
        firstMs: round(p.ms),
        firstSteps: Object.fromEntries(
          Object.entries(p.timings).map(([k, v]) => [k, round(v)]),
        ),
      };
    }

    console.log(
      "  4. the pool on a changed call, one block before the call landed",
    );
    for (const [circuit, { call, word }] of Object.entries(POOL_CALLS)) {
      const tx = await provider.getTransaction(landed[circuit].txHash);
      const sent = { from: tx.from, to: tx.to, blockTag: tx.blockNumber - 1 };
      const given = poolAbi.decodeFunctionData(call, tx.data).toArray();
      const [proof, words] = [given[0], [...given[1]]];
      const withArgs = (p, w) =>
        poolAbi.encodeFunctionData(call, [p, w, ...given.slice(2)]);
      check(
        `${call} as sent`,
        await poolSays({ ...sent, data: tx.data }),
        "passes",
      );
      check(
        `${call} with proof byte ${FLIPPED_BYTES[0]} flipped`,
        await poolSays({
          ...sent,
          data: withArgs(flipped(proof, FLIPPED_BYTES[0]), words),
        }),
        "reverts InvalidProof",
      );
      check(
        `${call} with word ${word} raised by one`,
        await poolSays({ ...sent, data: withArgs(proof, raised(words, word)) }),
        "reverts InvalidProof",
      );
    }

    console.log(
      "  5. each circuit again: the key loads, then proofs on the loaded key",
    );
    for (const circuit of CIRCUITS) {
      const runs = [];
      const before = threadCpu(pids());
      for (let i = 0; i <= Number(args.warm); i++)
        runs.push(await ask("again", circuit));
      const workerSeconds = [...threadCpu(pids())]
        .filter(([, t]) => t.name.startsWith("DedicatedWorker"))
        .map(([tid, t]) => t.seconds - (before.get(tid)?.seconds ?? 0));
      if (circuit === LARGEST) {
        requireSharedWork(threads, workerSeconds);
        check(
          `${circuit}: worker threads that shared the proofs`,
          workerSeconds.filter((s) => s > 0.2 * Math.max(...workerSeconds))
            .length >= threads,
          true,
        );
      }
      const [switched, ...loaded] = runs;
      check(
        `${circuit}: Solidity verifier on the last of ${runs.length} more proofs`,
        await verifierSays(
          circuit,
          runs.at(-1).proof,
          runs.at(-1).publicInputs,
        ),
        "true",
      );
      Object.assign(report.circuits[circuit], {
        keyLoadMs: round(switched.timings.keyMs),
        warmMs: round(median(loaded.map((r) => r.ms))),
        warmProveMs: round(median(loaded.map((r) => r.timings.proveMs))),
        warmWitnessMs: round(median(loaded.map((r) => r.timings.witnessMs))),
        warmVerifyMs: round(median(loaded.map((r) => r.timings.verifyMs))),
      });
    }
    const all = await ask("proofs");
    requireDistinct(all.map((p) => p.proof));
    check(
      "proofs made, all different",
      new Set(all.map((p) => p.proof)).size,
      all.length,
    );

    console.log("  6. the worker is ended and started again");
    const closed = await ask("closeAndRestart", "deposit");
    check(
      "a proof in hand when the prover is closed",
      closed.ended,
      "proof failed for deposit: the prover was closed",
    );
    check("the next proof, from a new worker", closed.verified, true);
    const late = await ask("pastDeadline", "deposit", DEADLINE_MS);
    check(
      "a proof its worker never answers",
      late.silent,
      `proof failed for deposit: the prover gave no sign for ${DEADLINE_MS / 1000} s and was stopped; try again`,
    );
    check(
      "the wait ended at the deadline",
      late.waitedMs >= DEADLINE_MS && late.waitedMs < 2 * DEADLINE_MS,
      true,
    );
    check("workers ended by the deadline", late.endedByDeadline, 1);
    check("workers started, the second for the next proof", late.started, 2);
    check("the next proof, from the second worker", late.verified, true);
    report.peakRssMb = round(stopMemory().largestRssKb / 1024);

    console.log(
      "  7. a first visit that proves at once looks to the server like one that proves nothing",
    );
    paced.on = true;
    report.firstAction = {};
    for (const circuit of FIRST_ACTIONS) {
      paced.sent.length = 0;
      const visit = await ask("firstVisit", circuit);
      const sent = [...paced.sent];
      check(
        `first action ${circuit}: key files asked for, in the manifest's order`,
        sent.map((row) => row.path).join(" "),
        keyFiles.join(" "),
      );
      const pauses = sent
        .slice(1)
        .map((row, i) => row.askedAt - sent[i].endedAt);
      const longestPauseMs = Math.max(...pauses);
      report.firstAction[circuit] = {
        longestPauseMs,
        fetchMs: sent.at(-1).endedAt - sent[0].askedAt,
      };
      if (circuit === "none") continue;
      check(
        `first action ${circuit}: the proof verified`,
        visit.verified,
        true,
      );
      check(
        `first action ${circuit}: its witness begun after the last key file was sent`,
        visit.witnessAt >= sent.at(-1).endedAt,
        true,
      );
      check(
        `first action ${circuit}: longest pause between two requests (${longestPauseMs} ms) within ${PAUSE_MARGIN_MS} ms of a visit without an action (${report.firstAction.none.longestPauseMs} ms)`,
        longestPauseMs <=
          report.firstAction.none.longestPauseMs + PAUSE_MARGIN_MS,
        true,
      );
    }
    paced.on = false;
    await page.close();

    console.log("  8. a second visit: everything from the browser's cache");
    const fetchedBefore = asked.filter((p) =>
      p.startsWith("/prover/keys/"),
    ).length;
    const again = await open();
    await again.ask("start", setup);
    const revisit = await again.ask("warmUp");
    check(
      "key files fetched on the second visit",
      asked.filter((p) => p.startsWith("/prover/keys/")).length - fetchedBefore,
      0,
    );
    report.secondVisit = { warmUpMs: round(revisit.ms) };
    report.load = loadAverage();
  } finally {
    await browser.close();
    await new Promise((done) => server.close(done));
  }
  return report;
}

const pageDir = mkdtempSync(join(tmpdir(), "howl-browser-check-"));
const sessions = [];
try {
  bundlePage(pageDir);
  const snapshot = await provider.send("evm_snapshot", []);
  let current = snapshot;
  for (const threads of args.threads.split(",").map(Number)) {
    console.log(`Session with ${threads} thread${threads > 1 ? "s" : ""}`);
    if (sessions.length > 0) {
      if ((await provider.send("evm_revert", [current])) !== true)
        throw new Error("the node did not go back to the snapshot");
      current = await provider.send("evm_snapshot", []);
    }
    sessions.push(await session(threads, pageDir));
  }
} finally {
  rmSync(pageDir, { recursive: true, force: true });
}

const files = (c) => [c.calculator, c.vk, c.bundle];
const total = (paths, kind) =>
  paths.reduce((sum, path) => sum + sizes[path][kind], 0);
const prover = (build) => [
  manifest.worker.path,
  manifest[build].script.path,
  ...manifest[build].helpers.map((helper) => helper.path),
  manifest[build].wasm.path,
];
const result = {
  site: {
    points: manifest.points,
    manifestSha256: createHash("sha256")
      .update(readFileSync(join(site, "manifest.json")))
      .digest("hex"),
    circuits: Object.fromEntries(
      manifest.circuits.map((c) => [
        c.name,
        {
          constraints: c.constraints,
          bytes: total(
            files(c).map((f) => f.path),
            "bytes",
          ),
          brotli: total(
            files(c).map((f) => f.path),
            "brotli",
          ),
        },
      ]),
    ),
    keysBytes: total(
      manifest.circuits.flatMap(files).map((f) => f.path),
      "bytes",
    ),
    keysBrotli: total(
      manifest.circuits.flatMap(files).map((f) => f.path),
      "brotli",
    ),
    proverBytes: {
      threads: total(prover("threads"), "bytes"),
      single: total(prover("single"), "bytes"),
    },
    proverBrotli: {
      threads: total(prover("threads"), "brotli"),
      single: total(prover("single"), "brotli"),
    },
  },
  checks: checks.length,
  sessions,
};
writeFileSync(args.out, `${JSON.stringify(result, null, 2)}\n`);
console.log(
  `BROWSER CHECK PASS: ${checks.length} checks, ${sessions.length} sessions; ${args.out}`,
);
