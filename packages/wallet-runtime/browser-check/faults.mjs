// Fault cases for the browser prover and store: each prints what the page saw next to what it should see.
// Usage: PORT=18822 node faults.mjs [case ...]
import { createServer } from "node:http";
import { mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { createDecipheriv } from "node:crypto";
import { homedir, tmpdir } from "node:os";
import { dirname, extname, join, normalize } from "node:path";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright";
import { build } from "vite";

const HERE = dirname(fileURLToPath(import.meta.url));
const DIST = join(HERE, "dist");
const PORT = Number(process.env.PORT ?? "18822");
const SRS = join(homedir(), ".howl-srs");
const G1 = readFileSync(join(SRS, "bn254_g1_compressed.dat")).subarray(
  0,
  4_194_304,
);
const G2 = readFileSync(join(SRS, "bn254_g2.dat"));
const MIME = {
  ".html": "text/html",
  ".js": "text/javascript",
  ".wasm": "application/wasm",
};
let plain = false;

const server = createServer((req, res) => {
  const path = new URL(req.url, "http://x").pathname;
  if (path.startsWith("/stall/")) return;
  if (path.startsWith("/wrong/")) {
    res
      .writeHead(200)
      .end(Buffer.alloc(path.endsWith("g2.dat") ? 128 : 4_194_304, 7));
    return;
  }
  const srs = { "/srs/g1_compressed.dat": G1, "/srs/g2.dat": G2 }[path];
  if (srs !== undefined) {
    res.writeHead(200, { "Content-Type": "application/octet-stream" }).end(srs);
    return;
  }
  const file = join(DIST, path === "/" ? "index.html" : normalize(path));
  try {
    const body = readFileSync(file);
    res.writeHead(200, {
      "Content-Type": MIME[extname(file)] ?? "application/octet-stream",
      ...(plain
        ? {}
        : {
            "Cross-Origin-Opener-Policy": "same-origin",
            "Cross-Origin-Embedder-Policy": "require-corp",
          }),
    });
    res.end(body);
  } catch {
    res.writeHead(404).end();
  }
});
await new Promise((ok) => server.listen(PORT, "127.0.0.1", ok));
const at = (name, extra = "") =>
  `http://127.0.0.1:${PORT}/?check=faults&case=${name}${extra}`;

if (process.env.SKIP_BUILD !== "1")
  await build({
    root: HERE,
    configFile: join(HERE, "vite.config.js"),
    logLevel: "error",
  });

const show = (name, value) => console.log(`${name}: ${JSON.stringify(value)}`);
async function visit(page, url) {
  page.on("pageerror", (e) => console.log(`  page error: ${e.message}`));
  await page.goto(url);
  return page.evaluate(() => window.result);
}
/** One case in a fresh browser context; `prepare` plants the fault. */
async function one(name, { extra, prepare, label } = {}) {
  const context = await chromium.launch().then((b) => b.newContext());
  const page = await context.newPage();
  await page.exposeFunction("residentMB", async () => {
    const cdp = await context.browser().newBrowserCDPSession();
    const { processInfo } = await cdp.send("SystemInfo.getProcessInfo");
    const pages = processInfo
      .filter((x) => x.type === "renderer")
      .map(
        (x) =>
          Number(readFileSync(`/proc/${x.id}/statm`, "utf8").split(" ")[1]) *
          4096,
      );
    return Math.round(Math.max(...pages) / 1e6);
  });
  await page.exposeFunction("workers", () => page.workers().length);
  if (prepare) await prepare(page, context);
  const r = await visit(page, at(name, extra));
  show(label ?? `${name}${extra ?? ""}`, r.ok ? r.value : r.error);
  await context.browser().close();
}
/** Breaks requests whose path matches until the page calls heal(). */
const broken = (pattern, how) => async (page) => {
  let on = true;
  await page.exposeFunction("heal", () => {
    on = false;
  });
  await page.route(pattern, (route) => (on ? how(route) : route.continue()));
};
const abort = (route) => route.abort();
const notFound = (route) => route.fulfill({ status: 404, body: "" });

const CASES = {
  pair: () => one("pair"),
  grow: () => one("grow"),
  restarts: () => one("restarts"),
  close: async () => {
    for (const ms of [0, 60, 150, 300, 500, 700])
      await one("closeDuring", { extra: `&after=${ms}` });
    await one("closeWhileStarting");
  },
  start: async () => {
    for (const [label, pattern, how] of [
      ["reference points unreachable", "**/srs/**", abort],
      ["main worker script unreachable", "**/main.worker-*.js", abort],
      ["main worker script 404", "**/main.worker-*.js", notFound],
      ["thread worker script unreachable", "**/thread.worker-*.js", abort],
      ["bb wasm chunk unreachable", "**/barretenberg-threads-*.js", abort],
      ["noir wasm unreachable", "**/acvm_js_bg-*.wasm", abort],
    ])
      await one("firstStartFails", { prepare: broken(pattern, how), label });
    await one("closeAfterFailedStart");
  },
  hosts: async () => {
    await one("stalledHost");
    await one("badCache");
    await one("badHost");
  },
  gone: () =>
    one("workerGone", {
      prepare: async (page) =>
        page.exposeFunction("endWorker", async () => {
          const main = page
            .workers()
            .find((w) => w.url().includes("main.worker"));
          await main.evaluate(() => self.close()).catch(() => undefined);
        }),
    }),
  trap: () =>
    one("trap", {
      prepare: (page) =>
        page.route("**/main.worker-*.js", async (route) => {
          const r = await route.fetch();
          const text = await r.text();
          const mark = /random_get:\s*\((\w+),\s*(\w+)\)\s*=>\s*\{/;
          if (!mark.test(text)) throw new Error("no random_get to plant in");
          await route.fulfill({
            response: r,
            body: text.replace(
              mark,
              (m) =>
                `${m}if((globalThis.__n=(globalThis.__n??0)+1)===${process.env.TRAP_AT ?? 40})throw new Error("planted: out of memory");`,
            ),
          });
        }),
    }),
  badWitness: () => one("badWitness"),
  text: () => one("twoWallets"),
  order: () => one("order"),
  refusedOpen: () => one("refusedOpen"),

  blocked: async () => {
    const context = await chromium.launch().then((b) => b.newContext());
    const a = await context.newPage();
    show("tab A opens the store", (await visit(a, at("openStore"))).value);
    const b = await context.newPage();
    show(
      "tab B clears the database, then opens it",
      (await visit(b, at("wipe"))).value,
    );
    const c = await context.newPage();
    show("a third tab opens the store", (await visit(c, at("openOnly"))).value);
    await context.browser().close();
    const next = await chromium.launch().then((x) => x.newContext());
    const old = await next.newPage();
    await visit(old, at("openStore"));
    const fresh = await next.newPage();
    show(
      "a later page version upgrades the database while an old tab is open",
      (await visit(fresh, at("newerVersion"))).value,
    );
    const third = await next.newPage();
    show(
      "and the store opens meanwhile",
      (await visit(third, at("openOnly"))).value,
    );
    await next.browser().close();
  },

  firstVisit: async () => {
    const context = await chromium.launch().then((b) => b.newContext());
    let waiting = [];
    await context.exposeFunction(
      "bothReady",
      () =>
        new Promise((ok) => {
          waiting.push(ok);
          if (waiting.length === 2) waiting.forEach((go) => go());
        }),
    );
    const tabs = await Promise.all([context.newPage(), context.newPage()]);
    const seen = await Promise.all(
      tabs.map((t, i) => visit(t, at("firstVisit", `&tab=${i + 1}`))),
    );
    show(
      "two tabs on a first visit",
      seen.map((s) => s.value ?? s.error),
    );
    const after = await context.newPage();
    show(
      "the phrase the browser kept",
      (await visit(after, at("loadPhrase"))).value,
    );
    await context.browser().close();
  },

  reload: async () => {
    const counts = {};
    const context = await chromium.launch().then((b) => b.newContext());
    const page = await context.newPage();
    await visit(page, at("tryHold"));
    for (let i = 0; i < Number(process.env.N ?? 100); i++) {
      await page.reload();
      const r = await page.evaluate(() => window.result);
      counts[r.value] = (counts[r.value] ?? 0) + 1;
    }
    show("the lock after a reload of the tab that held it", counts);
    await context.browser().close();
  },

  // The back/forward cache on, as in a visitor's browser (Playwright turns it off).
  bfcache: async () => {
    const browser = await chromium.launch({
      channel: "chromium",
      ignoreDefaultArgs: ["--disable-back-forward-cache"],
    });
    show("browser", browser.version());
    const context = await browser.newContext();
    const page = await context.newPage();
    const elsewhere = `http://localhost:${PORT}/?check=faults&case=away`;
    const away = at("away");
    const label = "another page of this site";
    {
      show(
        `the wallet opens (${label} next)`,
        (await visit(page, at("hold"))).value,
      );
      await page.goto(away);
      const again = [];
      for (let i = 0; i < 6; i++) {
        const other = await context.newPage();
        again.push((await visit(other, at("tryHold"))).value);
        await other.close();
        await page.waitForTimeout(2_000);
      }
      show(
        `the only wallet tab went to ${label}; a new tab opens the wallet, every 2 s`,
        again,
      );
      show(
        "the same tab types the wallet's address again",
        (await visit(page, at("tryHold"))).value,
      );
      await page.goto("about:blank");
      await page.close();
      const fresh = await context.newPage();
      show("after that tab closed", (await visit(fresh, at("tryHold"))).value);
      await fresh.close();
      {
        const p2 = await context.newPage();
        await visit(p2, at("hold"));
        await p2.evaluate(() => (window.mark = 1));
        await p2.goto(away);
        await p2.goBack({ waitUntil: "commit" });
        await p2.waitForTimeout(300);
        show(
          "back button",
          await p2.evaluate(async () => ({
            sameDocument: window.mark === 1,
            held: (await navigator.locks.query()).held.length,
          })),
        );
        await p2.close();
      }
    }
    for (const [first, away] of [
      ["holdProving", at("away")],
      ["holdProving", elsewhere],
      ["hold", elsewhere],
    ]) {
      const tab = await context.newPage();
      const opened = (await visit(tab, at(first))).value;
      await tab.goto(away);
      await tab.waitForTimeout(1_000);
      show(
        `${opened}; the tab went to ${new URL(away).hostname}, then typed the wallet's address again`,
        (await visit(tab, at("tryHold"))).value,
      );
      await tab.close();
    }
    const p3 = await context.newPage();
    await visit(p3, at("hold"));
    await p3.goto(elsewhere);
    const p4 = await context.newPage();
    show(
      "the only wallet tab went to another site; a new tab opens the wallet",
      (await visit(p4, at("tryHold"))).value,
    );
    await browser.close();
  },

  holdAtOnce: () => one("holdAtOnce"),
  defaults: async () => {
    await one("defaults", { label: "isolated, default threads" });
    plain = true;
    await one("defaults", { label: "no isolation headers, default threads" });
    plain = false;
    await one("defaults", {
      extra: "&host=https://crs.aztec-labs.com",
      label: "the second host alone",
    });
  },
  // setMany resolved, then every process of the browser is killed.
  power: async () => {
    const profile = mkdtempSync(join(tmpdir(), "howl-kill-"));
    const context = await chromium.launchPersistentContext(profile);
    const page = await context.newPage();
    await page.exposeFunction("die", () => {
      execFileSync("pkill", ["-9", "-f", profile]);
    });
    await page.goto(at("writeThenDie")).catch(() => undefined);
    await page.evaluate(() => window.result).catch(() => undefined);
    await context.close().catch(() => undefined);
    const again = await chromium.launchPersistentContext(profile);
    show(
      "a row whose setMany resolved, after the browser was killed",
      (await visit(await again.newPage(), at("readLast"))).value,
    );
    await again.close();
    rmSync(profile, { recursive: true, force: true });
  },
  forgotten: () => CASES.disk("forget"),

  // The phrase from the files on disk alone: every 32-byte window is tried as the AES key.
  disk: async (step = "savePhrase") => {
    const profile = mkdtempSync(join(tmpdir(), "howl-disk-"));
    const context = await chromium.launchPersistentContext(profile);
    const page = await context.newPage();
    show("disk", (await visit(page, at(step))).value);
    await context.close();
    const dir = join(profile, "Default", "IndexedDB");
    const files = readdirSync(dir, { recursive: true, withFileTypes: true })
      .filter((f) => f.isFile())
      .map((f) => readFileSync(join(f.parentPath, f.name)));
    rmSync(profile, { recursive: true, force: true });
    const phraseBytes = 75;
    let opened = null;
    for (const bytes of files) {
      const ivTag = bytes.indexOf(Buffer.from("iv"));
      if (ivTag < 0) continue;
      const near = (from, n) =>
        Array.from({ length: n }, (_, i) => from + i).filter((o) => o >= 0);
      const keyTag = bytes.indexOf(Buffer.from("key"));
      const sealedTag = bytes.indexOf(Buffer.from("sealed"));
      for (const k of near(keyTag, 40))
        for (const v of near(ivTag, 24))
          for (const s of near(sealedTag, 24)) {
            if (opened !== null) break;
            const body = bytes.subarray(s, s + phraseBytes + 16);
            if (body.length < phraseBytes + 16) continue;
            try {
              const d = createDecipheriv(
                "aes-256-gcm",
                bytes.subarray(k, k + 32),
                bytes.subarray(v, v + 12),
              );
              d.setAuthTag(body.subarray(phraseBytes));
              opened = Buffer.concat([
                d.update(body.subarray(0, phraseBytes)),
                d.final(),
              ]).toString();
            } catch {
              continue;
            }
          }
    }
    show("the phrase opened from the copied files", opened);
  },
};

const names = process.argv.slice(2);
for (const n of names.length ? names : Object.keys(CASES)) {
  console.log(`== ${n}`);
  try {
    await CASES[n]();
  } catch (err) {
    console.log(`${n} failed to run: ${err.stack ?? err}`);
  }
}
server.close();
process.exit(0);
