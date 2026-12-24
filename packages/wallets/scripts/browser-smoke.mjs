// Browser viability gate. Bundles the note core for a browser target, runs it in headless Chromium, and
// asserts the note leaf it computes is byte-identical to the one node computes.
//
// It exists because "the SDK works in a browser" was an assumption nobody had executed. It does not: the
// core needs three bundler shims, because `@aztec/foundation` imports node's `util` for `inspect.custom`,
// reaches `tty` through a logger, and its `poseidon2Hash` is backed by Barretenberg WASM behind
// `process.env.BB_WASM_PATH`. All three are build-time concerns, none is a code change, and this proves it.
//
// Two modes. `--bundle-only` stops after the bundle: it needs no browser, runs in about a second, and
// catches the regression that actually happens (a node-only import creeping into the crypto core, which
// makes the package unbundleable for every browser consumer). That mode is the CI gate. The full run also
// launches Chromium and compares leaves, which proves RUNTIME parity but costs a browser download, so it
// stays a local/periodic check rather than a per-commit one.
//
// Run: node scripts/browser-smoke.mjs [--bundle-only]   (full mode needs a Chromium; CHROME_PATH overrides)
import { createServer } from "node:http";
import { readFile, mkdtemp, writeFile, rm } from "node:fs/promises";
import { spawn } from "node:child_process";
import { tmpdir } from "node:os";
import { join, extname, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";

const HERE = dirname(fileURLToPath(import.meta.url));
const PKG = join(HERE, "..");
const require = createRequire(import.meta.url);

// The one fixture. Any drift here is a cross-environment parity break, which is the whole point.
const NOTE_ENTRY = join(PKG, "dist/note/index.js");
const NOTE = {
  noteVersion: (await import(NOTE_ENTRY)).NOTE_VERSION,
  assetId: 0x1234567890123456789012345678901234567890n,
  noteType: 0n,
  conditionsHash: 0n,
  value: 100n,
  owner: 7n,
  psi: 9n,
  parents: 0n,
  cMintX: 11n,
};
// The fixture's leaf as the circuit model gives it: a stale version in NOTE fails here, in both modes.
const FIXTURE_LEAF =
  "23077315608436712707326622693831799332190054664569399811580202988886055660937";
const noteLiteral = `{ ${Object.entries(NOTE)
  .map(([k, v]) => `${k}: ${v}n`)
  .join(", ")} }`;

async function nodeLeaf() {
  const note = await import(NOTE_ENTRY);
  return (await note.noteLeaf(NOTE)).toString();
}

function findChrome() {
  if (process.env["CHROME_PATH"]) return process.env["CHROME_PATH"];
  const roots = [join(process.env["HOME"] ?? "", ".cache/ms-playwright")];
  for (const root of roots) {
    for (const name of ["chromium-1223", "chromium-1217"]) {
      const p = join(root, name, "chrome-linux64", "chrome");
      try {
        require("node:fs").accessSync(p);
        return p;
      } catch {
        /* keep looking */
      }
    }
  }
  return null;
}

const BUNDLE_ONLY = process.argv.includes("--bundle-only");

async function main() {
  const expected = await nodeLeaf();
  if (expected !== FIXTURE_LEAF) {
    throw new Error(
      `browser-smoke: the fixture's leaf is ${expected}, the pinned one is ${FIXTURE_LEAF}`,
    );
  }

  const esbuild = require("esbuild");
  const dir = await mkdtemp(join(tmpdir(), "howl-browser-smoke-"));
  await writeFile(
    join(dir, "probe.mjs"),
    `import { noteLeaf } from ${JSON.stringify(NOTE_ENTRY)};
const out = await noteLeaf(${noteLiteral});
globalThis.__LEAF__ = out.toString();`,
  );
  await writeFile(
    join(dir, "page.html"),
    `<!doctype html><body><div id=out>PENDING</div><script type=module>
const el=document.getElementById("out");
try { await import("./bundle.js"); el.textContent="OK:"+(globalThis.__LEAF__??"none"); }
catch(e){ el.textContent="ERR:"+(e&&e.message?e.message:String(e)); }
</script>`,
  );

  esbuild.buildSync({
    entryPoints: [join(dir, "probe.mjs")],
    bundle: true,
    platform: "browser",
    format: "esm",
    outfile: join(dir, "bundle.js"),
    logLevel: "silent",
    alias: {
      util: join(PKG, "browser-shims/util.js"),
      tty: join(PKG, "browser-shims/tty.js"),
    },
    inject: [join(PKG, "browser-shims/globals.js")],
  });

  if (BUNDLE_ONLY) {
    await rm(dir, { recursive: true, force: true });
    console.log(
      "browser-smoke: bundle OK (browser target resolves, no node-only imports)",
    );
    return;
  }

  // COOP/COEP so the page is cross-origin isolated, which is what bb.js checks before using threads.
  const server = createServer((q, s) => {
    const f = join(
      dir,
      q.url === "/" ? "page.html" : (q.url ?? "").split("?")[0],
    );
    readFile(f).then(
      (d) => {
        const mime =
          {
            ".html": "text/html",
            ".js": "text/javascript",
            ".wasm": "application/wasm",
          }[extname(f)] ?? "application/octet-stream";
        s.writeHead(200, {
          "Content-Type": mime,
          "Cross-Origin-Opener-Policy": "same-origin",
          "Cross-Origin-Embedder-Policy": "require-corp",
        });
        s.end(d);
      },
      () => {
        s.writeHead(404);
        s.end("nf");
      },
    );
  });
  await new Promise((r) => server.listen(0, r));
  const port = server.address().port;

  const chrome = findChrome();
  if (chrome === null) {
    server.close();
    await rm(dir, { recursive: true, force: true });
    throw new Error(
      "browser-smoke: no Chromium found. Set CHROME_PATH, or install one via playwright.",
    );
  }

  const dom = await new Promise((resolve, reject) => {
    const p = spawn(chrome, [
      "--headless",
      "--disable-gpu",
      "--no-sandbox",
      "--virtual-time-budget=30000",
      "--dump-dom",
      `http://127.0.0.1:${port}/`,
    ]);
    let buf = "";
    p.stdout.on("data", (d) => (buf += d));
    p.on("error", reject);
    p.on("close", () => resolve(buf));
  });

  server.close();
  await rm(dir, { recursive: true, force: true });

  const m = /id="out">([^<]*)/.exec(dom);
  const got = m === null ? "NO-OUTPUT" : m[1];
  if (!got.startsWith("OK:")) {
    throw new Error(
      `browser-smoke: the core did not run in Chromium -> ${got}`,
    );
  }
  const browserLeaf = got.slice(3);
  if (browserLeaf !== expected) {
    throw new Error(
      `browser-smoke: PARITY BROKEN\n  node    ${expected}\n  browser ${browserLeaf}`,
    );
  }
  console.log(`browser-smoke: OK, node and Chromium agree on ${expected}`);
}

main().catch((e) => {
  console.error(e.message);
  process.exit(1);
});
