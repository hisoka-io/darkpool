// A page in its own folder, as a page team has it: the guide's page and worker word for word, its two files copied, and
// a Vite config that spreads `howl`. Says what a build and the dev server make of it.
// Usage: node outside.mjs <empty folder> [variant...]; a variant is a comma list of what the guide leaves out:
//   globals (its import path), headers, fs, foundation (@aztec/foundation left out of the pre-bundling,
//   its CommonJS parts put in), twobb (each bb.js import to its own copy),
//   pageglobals (globals.js first in the page too), esnext; and of what to run: fake (the
//   stand-in alone), raven (the guide's private reads; RAVEN names the folder of the two packages), dev, preview, nobuild.
import { execFileSync, spawn } from "node:child_process";
import {
  copyFileSync,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const [, , app, ...variants] = process.argv;
const REPO =
  process.env.REPO ?? fileURLToPath(new URL("../../..", import.meta.url));
const CHECK = join(REPO, "packages/wallet-runtime/browser-check");
const PORT = Number(process.env.PORT ?? 18883);
const plain = (text) => `${text}`.replace(/\u001b\[[0-9;]*m/g, "");
const put = (name, text) => writeFileSync(join(app, name), text);
const FAKE = `import { FakeWallet } from "@hisoka/wallet-runtime/fake";
const say = (t) => { document.getElementById("s").textContent = t; };
const wallet = new FakeWallet({ holds: { hUSD: 150_000_000n }, spendsBy: "relayer", progress: (at) => console.log(JSON.stringify(at)) });
wallet.shield("hUSD", 5_000_000n).then(() => wallet.balance()).then(({ block }) => say("open, isolated " + crossOriginIsolated + ", balance at " + block), (err) => say("failed " + err.message));
`;
const PAGE = `import { BrowserProvider } from "ethers";
import { newPhrase, openPageWallet, savedPhrase } from "@hisoka/wallet-runtime/page";
const show = (at) => console.log(JSON.stringify(at));
const say = (t) => { document.getElementById("s").textContent = t; };
try {
  const kept = await savedPhrase();
  const wallet = await openPageWallet({
    phrase: kept ?? newPhrase(),
    worker: new Worker(new URL("./wallet.worker.js", import.meta.url), { type: "module" }),
    progress: show,
  });
  const { block, servedBy, servedReason } = await wallet.balance();
  say("open, isolated " + crossOriginIsolated + ", balance at " + block + " from " + servedBy + (servedReason ? ": " + servedReason : ""));
} catch (err) { say("failed " + err.message); }
export { BrowserProvider };
`;
const WORKER = `import "./globals.js";
import { HOWL_SEPOLIA, openBrowserWallet, serveWallet } from "@hisoka/wallet-runtime/browser";
import { BrowserProver } from "@hisoka/prover/browser";
import { noirWasm } from "./noir.js";
const prover = new BrowserProver({ noirWasm });
serveWallet((ask) => openBrowserWallet({ network: HOWL_SEPOLIA, prover, ...ask }), self);
`;

const RAVEN = `import "./globals.js";
import { HOWL_SEPOLIA, openBrowserWallet, serveWallet } from "@hisoka/wallet-runtime/browser";
import { BrowserProver } from "@hisoka/prover/browser";
import { noirWasm } from "./noir.js";
import * as wasm from "@hisoka-io/howl-client-wasm-web";
import wasmUrl from "@hisoka-io/howl-client-wasm-web/howl_client_wasm_bg.wasm?url";
import { RavenHistorySource } from "@hisoka-io/raven-howl-client";
const RAVEN_URL = "http://127.0.0.1:19010";
const prover = new BrowserProver({ noirWasm });
serveWallet(async (ask) => {
  const wasmBytes = await (await fetch(wasmUrl)).arrayBuffer();
  const history = new RavenHistorySource({ url: RAVEN_URL, wasm, wasmBytes, onExchange: (e) => self.postMessage({ raven: e }) });
  return openBrowserWallet({ network: HOWL_SEPOLIA, prover, history, ...ask });
}, self);
`;

function write(has) {
  mkdirSync(join(app, "src"), { recursive: true });
  put(
    "package.json",
    JSON.stringify({
      name: "page",
      private: true,
      type: "module",
      dependencies: { ethers: "6.16.0" },
      devDependencies: { vite: "8.4.2" },
    }),
  );
  put(
    "index.html",
    '<!doctype html><title>page</title><p id="s">loading</p><script type="module" src="/src/page.js"></script>',
  );
  put(
    "src/page.js",
    has("fake")
      ? FAKE
      : has("pageglobals")
        ? `import "./globals.js";\n${PAGE}`
        : PAGE,
  );
  put("src/wallet.worker.js", has("raven") ? RAVEN : WORKER);
  for (const f of ["globals.js", "noir.js"])
    copyFileSync(join(CHECK, "src", f), join(app, "src", f));
  if (has("globals"))
    put(
      "src/globals.js",
      readFileSync(join(CHECK, "src/globals.js"), "utf8").replace(
        "../../../wallets",
        join(REPO, "packages/wallets"),
      ),
    );
  const bbjs = realpathSync(
    join(
      realpathSync(
        join(REPO, "packages/wallet-runtime/node_modules/@aztec/foundation"),
      ),
      "../bb.js",
    ),
  );
  const foundation = realpathSync(
    join(REPO, "packages/wallet-runtime/node_modules/@aztec/foundation"),
  );
  // CommonJS parts of @aztec/foundation and of the bb.js beside it: these the dev server has to bundle ahead.
  const parts = [
    "pino",
    "sha3",
    "hash.js",
    "detect-node",
    "bn.js",
    "pako",
    "lodash.clonedeepwith",
    "lodash.chunk",
  ].map((name) => [name, realpathSync(join(foundation, "../..", name))]);
  const leftOut = `resolve: { alias: [...howl.resolve.alias, ...${JSON.stringify(parts)}.map(([find, replacement]) => ({ find, replacement }))] },
  optimizeDeps: { ...howl.optimizeDeps, exclude: [...howl.optimizeDeps.exclude, "@aztec/foundation"], include: ${JSON.stringify(parts.map(([name]) => name))} },`;
  put(
    "vite.config.js",
    `import { defineConfig } from "vite";
import { howl } from ${JSON.stringify(join(CHECK, "vite.config.js"))};
const headers = { "Cross-Origin-Opener-Policy": "same-origin", "Cross-Origin-Embedder-Policy": "require-corp" };
export default defineConfig({
  ...howl,
  ${has("foundation") ? leftOut : ""}
  ${has("twobb") ? `plugins: [{ name: "two-bb", enforce: "pre", resolveId: (id, from) => id === "@aztec/bb.js" && from?.includes("/.vite/deps/") ? ${JSON.stringify(join(bbjs, "dest/browser/index.js"))} : null }],` : ""}
  ${has("esnext") ? 'build: { target: "esnext" },' : ""}
  server: { ${has("headers") ? "headers," : ""} ${has("fs") ? `fs: { allow: [".", ${JSON.stringify(REPO)}] },` : ""} },
  preview: { ${has("headers") ? "headers" : ""} },
});
`,
  );
  if (!existsSync(join(app, "node_modules")))
    execFileSync("npm", ["install", "--no-audit", "--no-fund"], {
      cwd: app,
      stdio: "inherit",
    });
  if (has("raven") && !existsSync(join(app, "node_modules/@hisoka-io"))) {
    const at = process.env.RAVEN;
    const newest = (name) =>
      join(
        at,
        readdirSync(at)
          .filter((f) => f.startsWith(name))
          .sort()
          .at(-1),
      );
    execFileSync(
      "npm",
      [
        "install",
        "--no-save",
        "--no-audit",
        "--no-fund",
        newest("hisoka-io-howl-client-wasm-web"),
        newest("hisoka-io-raven-howl-client"),
      ],
      { cwd: app, stdio: "inherit" },
    );
  }
}

function build() {
  try {
    execFileSync("npx", ["vite", "build"], { cwd: app, stdio: "pipe" });
    console.log("  build: HOLDS");
  } catch (err) {
    console.log(
      "  build: WRONG",
      plain(err.stderr)
        .split("\n")
        .filter((l) => l.trim())
        .slice(0, 8)
        .join("\n   "),
    );
  }
}

async function serve(chrome, how) {
  rmSync(join(app, "node_modules/.vite"), { recursive: true, force: true });
  const vite = spawn(
    "npx",
    [
      "vite",
      ...how,
      "--port",
      String(PORT),
      "--strictPort",
      "--host",
      "127.0.0.1",
    ],
    { cwd: app, stdio: ["ignore", "pipe", "pipe"], detached: true },
  );
  let said = "";
  for (const s of [vite.stdout, vite.stderr])
    s.on("data", (b) => {
      said += b;
    });
  const context = await chrome.newContext();
  try {
    for (let i = 0; i < 60 && !/ready in|Local:/.test(said); i++)
      await new Promise((r) => setTimeout(r, 500));
    for (const visit of ["first", "second"]) {
      const page = await context.newPage();
      const wrong = new Set();
      page.on("console", (m) => {
        if (m.type() === "error")
          wrong.add(`console: ${m.text().slice(0, 250)}`);
      });
      page.on("pageerror", (e) =>
        wrong.add(
          `page error: ${e.message.slice(0, 250)} ${(e.stack ?? "")
            .split("\n")
            .slice(1, 3)
            .map((l) => l.trim().slice(0, 120))
            .join(" < ")}`,
        ),
      );
      page.on("response", (r) => {
        if (r.status() >= 400)
          wrong.add(`http ${r.status()} ${r.url().slice(0, 200)}`);
      });
      const from = Date.now();
      await page.goto(`http://127.0.0.1:${PORT}/`);
      let got = "loading";
      while (
        got === "loading" &&
        Date.now() - from < (wrong.size ? 12_000 : 75_000)
      ) {
        await new Promise((r) => setTimeout(r, 500));
        got = await page
          .locator("#s")
          .textContent({ timeout: 5_000 })
          .catch(() => "loading");
      }
      console.log(
        `  ${how[0] ?? "dev server"}, ${visit} visit: ${got.startsWith("open") ? "HOLDS" : "WRONG"}  ${got}  ${Date.now() - from} ms ${[...wrong].join("; ")}`,
      );
      await page.close();
    }
  } finally {
    await context.close();
    try {
      process.kill(-vite.pid);
    } catch {
      /* it ended by itself */
    }
    const lines = plain(said)
      .split("\n")
      .filter((l) => /error|denied|allow|outside|restarting|optimi/i.test(l));
    if (lines.length)
      console.log(
        "   vite said:",
        [
          ...new Set(
            lines.map((l) => l.replace(/^[\d:]+ [AP]M /, "").slice(0, 260)),
          ),
        ]
          .slice(0, 6)
          .join("\n   "),
      );
    await new Promise((r) => setTimeout(r, 500));
  }
}

const chrome = variants.some((v) => /dev|preview/.test(v))
  ? await (await import("playwright")).chromium.launch()
  : null;
for (const variant of variants.length ? variants : [""]) {
  const has = (name) => variant.split(",").includes(name);
  console.log(`== ${variant || "as the guide says"}`);
  write(has);
  if (!has("nobuild")) build();
  if (has("dev")) await serve(chrome, []);
  if (has("preview")) await serve(chrome, ["preview"]);
}
await chrome?.close();
process.exit(0);
