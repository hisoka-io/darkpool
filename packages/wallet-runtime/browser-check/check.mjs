// Runs the browser checks in headless Chromium. Needs a workspace build (`pnpm build`), `npm ci` here, and the folder
// of the prover's files that packages/prover/scripts/browser-site.mjs writes (PROVER_SITE, else ./prover-site).
//
// Usage: node check.mjs prover|store|page|dev|live (run-live.mjs lists the settings of the live check)
import { createServer } from "node:http";
import { mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, extname, join, normalize } from "node:path";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright";
import { build, createServer as createDevServer } from "vite";
import { PROVER_SITE } from "./howl.vite.js";
import { live } from "./run-live.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const DIST = join(HERE, "dist");
const PORT = Number(process.env.PORT ?? "18810");
const MIME = {
  ".html": "text/html",
  ".js": "text/javascript",
  ".wasm": "application/wasm",
};

/** The prover's files are served under this path, one to one from `PROVER_SITE`. */
const PROVER_PATH = "/prover/";
/** The prover's own worker script, as its manifest names it. */
const PROVER_WORKER = JSON.parse(
  readFileSync(join(PROVER_SITE, "manifest.json"), "utf8"),
).worker.path;

/** Serves the built page and the prover's files, with the two isolation headers or without them. A path under /stall/
 *  never answers. */
async function serve(isolated, port) {
  const server = createServer((req, res) => {
    const path = new URL(req.url, "http://x").pathname;
    if (path.startsWith("/stall/")) return;
    const file = path.startsWith(PROVER_PATH)
      ? join(PROVER_SITE, normalize(path.slice(PROVER_PATH.length)))
      : join(DIST, path === "/" ? "index.html" : normalize(path));
    try {
      const body = readFileSync(file);
      res.writeHead(200, {
        "Content-Type": MIME[extname(file)] ?? "application/octet-stream",
        ...(isolated
          ? {
              "Cross-Origin-Opener-Policy": "same-origin",
              "Cross-Origin-Embedder-Policy": "require-corp",
            }
          : {}),
      });
      res.end(body);
    } catch {
      res.writeHead(404).end();
    }
  });
  await new Promise((ok) => server.listen(port, "127.0.0.1", ok));
  return { url: `http://127.0.0.1:${port}/`, close: () => server.close() };
}

async function open(browser, url) {
  const page = await browser.newPage();
  page.on("pageerror", (e) => console.error(`page error: ${e.message}`));
  await page.goto(url);
  const result = await page.evaluate(() => window.result);
  if (!result.ok) throw new Error(result.error);
  return { page, value: result.value };
}

/** Five circuits on 8 threads, and again on 1 thread without isolation: the prover accepts all ten under each
 *  circuit's pinned key, and refuses each with one byte flipped. */
async function prover(browser) {
  let accepted = 0;
  let refused = 0;
  for (const [i, { threads, isolated }] of [
    { threads: 8, isolated: true },
    { threads: 1, isolated: false },
  ].entries()) {
    const site = await serve(isolated, PORT + i);
    const { page, value } = await open(
      browser,
      `${site.url}?check=prover&threads=${threads}`,
    );
    await page.close();
    site.close();
    if (value.isolated !== isolated)
      throw new Error(`the page reads isolated ${value.isolated}`);
    console.log(
      `threads ${threads}, isolated ${isolated}: warm-up ${value.warmUpMs.toFixed(0)} ms; ${value.proofs.map((p) => `${p.circuit} ${p.ms.toFixed(0)} ms`).join(", ")}`,
    );
    if (value.proofs.length !== 5)
      throw new Error(`${value.proofs.length} proofs, want 5`);
    for (const p of value.proofs) {
      if (p.accepted === true) accepted++;
      else
        console.error(
          `${p.circuit} (${threads} threads): the pinned key refuses the proof`,
        );
      if (p.flippedAccepted === false) refused++;
      else
        console.error(
          `${p.circuit} (${threads} threads): the pinned key accepts a flipped byte`,
        );
    }
  }
  console.log(
    `the pinned keys accept ${accepted} of 10, refuse ${refused} of 10 with a flipped byte`,
  );
  if (accepted !== 10 || refused !== 10) throw new Error("prover check failed");
}

const PHRASE_WORDS =
  "legal winner thank year wave sausage worth useful yellow".split(" ");
const PRIVATE_NUMBERS = ["1234567890123456", "9876543210987654"];

/** Everything under `dir`, as bytes read one to one into a string. */
function bytesUnder(dir) {
  return readdirSync(dir, { recursive: true, withFileTypes: true })
    .filter((f) => f.isFile())
    .map((f) => readFileSync(join(f.parentPath, f.name)).toString("latin1"))
    .join("\n");
}
const holds = (text, secret) =>
  text.includes(secret) || text.includes([...secret].join("\0"));

/** The store across a reload, a second tab, a tab killed inside a write, and a dump. PLANT=1 stores rows unsealed and
 *  writes them one transaction each, and must fail. */
async function store() {
  const plant = process.env.PLANT === "1" ? "&plant" : "";
  const profile = mkdtempSync(join(tmpdir(), "howl-store-check-"));
  const site = await serve(true, PORT);
  const at = (step) => `${site.url}?check=store&step=${step}`;
  const failures = [];
  const expect = (what, got, want) => {
    const ok = JSON.stringify(got) === JSON.stringify(want);
    console.log(`${ok ? "ok  " : "FAIL"} ${what}: ${JSON.stringify(got)}`);
    if (!ok) failures.push(what);
  };
  let browser = await chromium.launchPersistentContext(profile);
  try {
    const written = await open(browser, `${at("write")}${plant}`);
    const leaked = [...PHRASE_WORDS, ...PRIVATE_NUMBERS].filter((s) =>
      holds(written.value, s),
    );
    expect(
      "words of the phrase, the nullifier or the payee in a dump",
      leaked,
      [],
    );
    expect(
      "the phrase key can leave the browser",
      written.value.includes("extractable true"),
      false,
    );
    await written.page.close();
    if (plant === "")
      expect(
        "read back after a reload",
        (await open(browser, at("read"))).value,
        {
          phrase:
            "legal winner thank year wave sausage worth useful legal winner thank yellow",
          attempt: "memo",
          addresses: 3,
        },
      );

    const first = await open(browser, at("hold"));
    expect(
      "a second tab",
      (await open(browser, at("second"))).value,
      "STORE_LOCKED",
    );
    await first.page.close();
    expect(
      "a new tab once the first is gone",
      (await open(browser, at("hold"))).value,
      "held",
    );

    const doomed = await browser.newPage();
    await doomed.goto(`${at("kill")}${plant}`);
    await doomed.waitForFunction(() => window.halfway === true);
    await doomed.goto("chrome://crash").catch(() => undefined);
    await browser.close();
    browser = await chromium.launchPersistentContext(profile);
    const { value: seen } = await open(browser, at("after"));
    expect("rows after a tab was killed inside setMany", seen, {
      old: 50,
      new: 0,
    });
    await browser.close();
    const disk = bytesUnder(join(profile, "Default", "IndexedDB"));
    expect(
      "the same words in the files on disk",
      [...PHRASE_WORDS, ...PRIVATE_NUMBERS].filter((s) => holds(disk, s)),
      [],
    );
  } finally {
    await browser.close().catch(() => undefined);
    site.close();
    rmSync(profile, { recursive: true, force: true });
  }
  if (failures.length > 0) throw new Error(failures.join("; "));
}

/** What a visitor's browser does around the wallet: two tabs on a first visit, a page left for another and returned to,
 *  a prover closed in the middle and a worker script out of reach. Nothing may hang, and no phrase may be lost. */
async function page() {
  const site = await serve(true, PORT);
  const at = (step) => `${site.url}?check=page&step=${step}`;
  const failures = [];
  const expect = (what, got, want) => {
    const ok = JSON.stringify(got) === JSON.stringify(want);
    console.log(`${ok ? "ok  " : "FAIL"} ${what}: ${JSON.stringify(got)}`);
    if (!ok) failures.push(what);
  };
  // Playwright turns the back/forward cache off; a visitor's browser has it.
  const browser = await chromium.launch({
    channel: "chromium",
    ignoreDefaultArgs: ["--disable-back-forward-cache"],
  });
  try {
    const context = await browser.newContext();
    const plain = await context.newPage();
    const crashes = [];
    plain.on("pageerror", (e) => crashes.push(e.message));
    await plain.goto(`${site.url}plain.html`);
    expect(
      "the page's own entries load with no shims",
      crashes.length > 0 ? crashes : await plain.evaluate(() => window.result),
      { shims: false, kept: null, phrase: true, tokens: ["hUSD", "hETH"] },
    );
    await plain.close();
    const blocked = await browser.newContext();
    await blocked.addInitScript(() => {
      IDBFactory.prototype.open = () => {
        throw new DOMException("The request was denied.", "SecurityError");
      };
    });
    const denied = await blocked.newPage();
    await denied.goto(at("open"));
    expect(
      "a browser that blocks site data",
      (await denied.evaluate(() => window.result)).value,
      "STORE_FAILED",
    );
    await blocked.close();

    const waiting = [];
    await context.exposeFunction(
      "bothReady",
      () =>
        new Promise((go) => {
          waiting.push(go);
          if (waiting.length === 2) for (const next of waiting) next();
        }),
    );
    const tabs = await Promise.all(
      [1, 2].map(() => open(context, at("first"))),
    );
    expect(
      "two tabs make a wallet each on a first visit: one is kept, and its tab opens it",
      tabs.map((t) => t.value).sort((a, b) => a.kept - b.kept),
      [
        { outcome: "STORE_LOCKED", kept: false },
        { outcome: "ok", kept: true },
      ],
    );
    for (const t of tabs) await t.page.close();

    const first = await open(context, at("open"));
    expect("the kept wallet opens again", first.value, "ok");
    const second = await open(context, at("open"));
    expect("in a second tab", second.value, "STORE_LOCKED");
    await first.page.evaluate(() => (window.same = true));
    await first.page.goto(at("nothing"), { waitUntil: "commit" });
    await second.page.reload();
    expect(
      "in the second tab once the first went to another page",
      (await second.page.evaluate(() => window.result)).value,
      "ok",
    );
    await first.page.goBack();
    expect(
      "the first page, brought back by the back button while the second tab holds the wallet",
      await first.page.evaluate(async () => ({
        sameDocument: window.same === true,
        opened: (await window.result).value,
      })),
      { sameDocument: false, opened: "STORE_LOCKED" },
    );

    expect("the prover", (await open(context, at("prover"))).value, {
      cut: "proof failed for deposit: the prover was closed",
      after: "ok",
    });
    const cutOff = await context.newPage();
    let reachable = false;
    await cutOff.exposeFunction("heal", () => {
      reachable = true;
    });
    await cutOff.route(`**${PROVER_PATH}${PROVER_WORKER}`, (route) =>
      reachable ? route.continue() : route.abort(),
    );
    await cutOff.goto(at("unreachable"));
    expect(
      "a proof while the prover's worker script is out of reach, and the next one",
      (await cutOff.evaluate(() => window.result)).value,
      {
        first: "start: the prover gave no answer in 4 s; try again",
        next: "ok",
      },
    );
  } finally {
    await browser.close();
    site.close();
  }
  if (failures.length > 0) throw new Error(failures.join("; "));
}

/** The page and the worker on Vite's dev server, first with nothing bundled ahead and then again: each opens a wallet. */
async function dev(browser) {
  const cacheDir = mkdtempSync(join(tmpdir(), "howl-dev-check-"));
  const server = await createDevServer({
    root: HERE,
    configFile: join(HERE, "vite.config.js"),
    cacheDir,
    logLevel: "silent",
    server: { port: PORT, host: "127.0.0.1", strictPort: true },
  });
  try {
    await server.listen();
    for (const visit of ["first", "second"]) {
      const context = await browser.newContext();
      const { value } = await open(
        context,
        `http://127.0.0.1:${PORT}/?check=page&step=open`,
      );
      await context.close();
      console.log(`${visit} visit on the dev server: ${value}`);
      if (value !== "ok") throw new Error(`the wallet does not open: ${value}`);
    }
  } finally {
    await server.close();
    rmSync(cacheDir, { recursive: true, force: true });
  }
}

const CHECKS = {
  dev,
  prover,
  store,
  page,
  live: (browser) => live(browser, serve, PORT),
};
const name = process.argv[2];
if (CHECKS[name] === undefined) {
  console.error(`usage: node check.mjs ${Object.keys(CHECKS).join("|")}`);
  process.exit(2);
}
if (process.env.SKIP_BUILD !== "1")
  await build({
    root: HERE,
    configFile: join(HERE, "vite.config.js"),
    logLevel: "warn",
  });
const browser = await chromium.launch({ headless: true });
let code = 0;
try {
  await CHECKS[name](browser);
  console.log(`${name} check: PASSED`);
} catch (err) {
  console.error(`${name} check: FAILED: ${err.stack ?? err}`);
  code = 1;
} finally {
  await browser.close();
}
process.exit(code);
