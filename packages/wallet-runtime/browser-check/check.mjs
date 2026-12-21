// Runs the browser checks in headless Chromium. Needs a workspace build (`pnpm build`), `npm ci` here, and native
// nargo artifacts plus bb 5.3.0 (BB_NATIVE_PATH) for the prover check.
//
// Usage: node check.mjs prover
import { execFileSync } from "node:child_process";
import { createServer } from "node:http";
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, extname, join, normalize } from "node:path";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright";
import { build } from "vite";

const HERE = dirname(fileURLToPath(import.meta.url));
const REPO = join(HERE, "../../..");
const DIST = join(HERE, "dist");
const PORT = Number(process.env.PORT ?? "18810");
const MIME = {
  ".html": "text/html",
  ".js": "text/javascript",
  ".wasm": "application/wasm",
};

/** Serves the built page, with the two isolation headers or without them. */
async function serve(isolated, port) {
  const server = createServer((req, res) => {
    const path = new URL(req.url, "http://x").pathname;
    const file = join(DIST, path === "/" ? "index.html" : normalize(path));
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

/** Five circuits on 8 threads, and again on 1 thread without isolation: native bb accepts all ten under keys whose
 *  hashes are the deployed verifiers', and refuses each with one byte flipped. */
async function prover(browser) {
  const bb = process.env.BB_NATIVE_PATH;
  if (!bb) throw new Error("set BB_NATIVE_PATH to bb 5.3.0");
  const golden = JSON.parse(
    readFileSync(
      join(
        REPO,
        "packages/evm-contracts/contracts/verifiers/vk-hashes.golden.json",
      ),
      "utf8",
    ),
  );
  const work = mkdtempSync(join(tmpdir(), "howl-browser-check-"));
  const verify = (vk, dir) => {
    try {
      execFileSync(
        bb,
        [
          "verify",
          "-t",
          "evm",
          "-k",
          vk,
          "-p",
          join(dir, "proof"),
          "-i",
          join(dir, "public_inputs"),
        ],
        { stdio: "pipe" },
      );
      return true;
    } catch {
      return false;
    }
  };
  let accepted = 0;
  let refused = 0;
  try {
    const keys = {};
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
        if (keys[p.circuit] === undefined) {
          const dir = join(work, `${p.circuit}-vk`);
          execFileSync(
            bb,
            [
              "write_vk",
              "-t",
              "evm",
              "-b",
              join(REPO, `packages/circuits/target/${p.circuit}.json`),
              "-o",
              dir,
            ],
            { stdio: "pipe" },
          );
          const hash = `0x${readFileSync(join(dir, "vk_hash")).toString("hex")}`;
          if (hash !== golden[p.circuit])
            throw new Error(
              `${p.circuit}: key hash ${hash}, the deployed verifier has ${golden[p.circuit]}`,
            );
          keys[p.circuit] = join(dir, "vk");
        }
        const dir = join(work, `${p.circuit}-t${threads}`);
        mkdirSync(dir);
        const proof = Buffer.from(p.proof, "hex");
        writeFileSync(join(dir, "proof"), proof);
        writeFileSync(
          join(dir, "public_inputs"),
          Buffer.concat(
            p.publicInputs.map((w) => Buffer.from(w.slice(2), "hex")),
          ),
        );
        if (verify(keys[p.circuit], dir)) accepted++;
        else
          console.error(
            `${p.circuit} (${threads} threads): native bb refuses the proof`,
          );
        proof[proof.length >> 1] ^= 1;
        writeFileSync(join(dir, "proof"), proof);
        if (!verify(keys[p.circuit], dir)) refused++;
        else
          console.error(
            `${p.circuit} (${threads} threads): native bb accepts a flipped byte`,
          );
      }
    }
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
  console.log(
    `native bb accepts ${accepted} of 10, refuses ${refused} of 10 with a flipped byte`,
  );
  if (accepted !== 10 || refused !== 10) throw new Error("prover check failed");
}

const CHECKS = { prover };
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
