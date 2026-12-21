// Runs the browser checks in headless Chromium. Needs a workspace build (`pnpm build`), `npm ci` here, and native
// nargo artifacts plus bb 5.3.0 (BB_NATIVE_PATH) for the prover check.
//
// Usage: node check.mjs prover|store|restore
import { execFileSync } from "node:child_process";
import { createServer } from "node:http";
import {
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, extname, join, normalize } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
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

/** Each pool's restored account, history and note tree, as one digest: a faster restore must read the same wallet. */
const POOLS = [
  {
    notes: 0,
    payers: 1,
    digest:
      "0xcf66e8232eda4cabd61ec1bac33c5273717cbb7d07f197a1586da7d7cbf94785",
  },
  {
    notes: 100,
    payers: 50,
    digest:
      "0xf6f91292a378dbe77518d59286f2a9e99cc4900836d8870c767bd60a8f85318b",
  },
  {
    notes: 500,
    payers: 250,
    digest:
      "0xd05f8645a94f7a3450f003e9f8258a650b5b4e1c990fc3cfc2ee93266a050571",
  },
  {
    notes: 500,
    payers: 10,
    digest:
      "0xab9cccc2da8880bedcc0ec4618dcaa4dde71af0964daf357ff54c3a5f3c47d5d",
  },
];

/** A sync's local work in the page and in Node: times to read, and the same account from every pool. */
async function restore(browser) {
  if (process.env.SKIP_BUILD !== "1")
    await build({
      root: HERE,
      configFile: false,
      logLevel: "warn",
      ssr: { external: true },
      build: { ssr: "src/restore.js", outDir: join(DIST, "node") },
    });
  const { measure } = await import(
    pathToFileURL(join(DIST, "node/restore.js")).href
  );
  const site = await serve(true, PORT);
  const failures = [];
  try {
    for (const { digest, ...shape } of POOLS) {
      const { page, value } = await open(
        browser,
        `${site.url}?check=restore&${new URLSearchParams(shape)}`,
      );
      await page.close();
      const results = { Chromium: value, Node: await measure(shape) };
      console.log(
        `${value.notes} notes at ${value.addresses} addresses, ${value.sent} paid out, ${value.leaves} leaves, ${value.logs} logs; ms, with the longest block of the thread in brackets`,
      );
      for (const [where, r] of Object.entries(results)) {
        console.log(
          `  ${where.padEnd(8)} ${Object.entries(r.times)
            .map(([k, t]) => `${k} ${t.ms.toFixed(0)} (${t.block.toFixed(0)})`)
            .join(", ")}`,
        );
        if (
          r.notes !== shape.notes ||
          r.digests.length !== 1 ||
          r.digests[0] !== digest
        )
          failures.push(
            `${where}, ${shape.notes} notes from ${shape.payers} payers: read ${r.notes} notes, digest ${r.digests.join(" and ")}, want ${digest}`,
          );
      }
    }
  } finally {
    site.close();
  }
  if (failures.length > 0) throw new Error(failures.join("; "));
}

const CHECKS = { prover, store, restore };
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
