// The page's own server for the road checks: the built pages, the worker file, and any extra files, with the two
// isolation headers the threaded prover needs. Plus a headless browser that records every host a page contacts.
import fs from "node:fs";
import http from "node:http";
import { createRequire } from "node:module";
import path from "node:path";
import playwright from "playwright-core";

export const RPC_URL =
  process.env.RPC ?? "https://ethereum-sepolia-rpc.publicnode.com";

const types = {
  ".html": "text/html",
  ".js": "text/javascript",
  ".json": "application/json",
  ".wasm": "application/wasm",
};

/** The folder `packages/prover/scripts/browser-site.mjs` wrote: the prover's programs, keys and manifest. */
export const PROVER_SITE =
  process.env.PROVER_SITE ?? path.join(import.meta.dirname, "prover-site");

const workerFile = createRequire(import.meta.url).resolve(
  "@hisoka-io/anon-rpc-worker/dist/anon-rpc-worker.js",
);

/**
 * The guide's content security policy: the worker's hidden frame starts from one known script, the prover loads its own
 * program from a data URL, and with the switch off the page asks `servers` itself.
 */
const policy = (servers) =>
  [
    "default-src 'self'",
    "script-src 'self' 'wasm-unsafe-eval' blob: 'sha256-Ym3P8QZAOfAK6j+zXubnGqDWrzVmA+sAoh1BfdRj0+s='",
    ["connect-src 'self' data:", ...servers].join(" "),
  ].join("; ");

/** Safari's frame: `cross-origin` because the sandbox gives the frame no origin of its own. */
const FRAME = "/mixnet-frame.html";
const frameHeaders = {
  "cross-origin-embedder-policy": "require-corp",
  "cross-origin-resource-policy": "cross-origin",
  "content-security-policy":
    "default-src 'none'; script-src 'wasm-unsafe-eval' blob: data: 'sha256-VdkZzr1zDg7liL4kVJjyOXqz5CcCzdpAsN1MhA+W+XU='",
};

/** @param {{port: number, files?: Record<string, string>, isolated?: boolean, root?: string, servers?: string[]}} options */
export async function servePages({
  port,
  files = {},
  isolated = true,
  root,
  servers,
}) {
  const known = {
    "/anon-rpc-worker.js": workerFile,
    [FRAME]: path.join(import.meta.dirname, "../frame/mixnet-frame.html"),
    ...files,
  };
  const dist = root ?? path.join(import.meta.dirname, "dist");
  const server = http.createServer((req, res) => {
    const { pathname } = new URL(req.url, "http://x");
    const file =
      known[pathname] ??
      path.join(
        dist,
        path.normalize(pathname === "/" ? "/index.html" : pathname),
      );
    if (!fs.existsSync(file)) return res.writeHead(404).end();
    const { size } = fs.statSync(file);
    const range = /^bytes=(\d+)-(\d+)$/.exec(req.headers.range ?? "");
    const start = range ? Number(range[1]) : 0;
    const end = range ? Math.min(Number(range[2]), size - 1) : size - 1;
    res.writeHead(range ? 206 : 200, {
      "content-type": types[path.extname(file)] ?? "application/octet-stream",
      "content-length": end - start + 1,
      ...(range ? { "content-range": `bytes ${start}-${end}/${size}` } : {}),
      ...(isolated
        ? {
            "cross-origin-opener-policy": "same-origin",
            "cross-origin-embedder-policy": "require-corp",
          }
        : {}),
      ...(servers ? { "content-security-policy": policy(servers) } : {}),
      ...(pathname === FRAME ? frameHeaders : {}),
    });
    fs.createReadStream(file, { start, end }).pipe(res);
  });
  await new Promise((ok) => server.listen(port, "127.0.0.1", ok));
  return { origin: `http://127.0.0.1:${port}`, close: () => server.close() };
}

/** Every file of the prover's folder, by the path the page asks for it under `/prover`. */
export function proverFiles() {
  if (!fs.existsSync(path.join(PROVER_SITE, "manifest.json")))
    throw new Error(
      `${PROVER_SITE} holds no manifest.json; write the prover's files with packages/prover/scripts/browser-site.mjs and name the folder in PROVER_SITE`,
    );
  const files = {};
  for (const entry of fs.readdirSync(PROVER_SITE, {
    recursive: true,
    withFileTypes: true,
  })) {
    if (!entry.isFile()) continue;
    const file = path.join(entry.parentPath, entry.name);
    files[
      `/prover/${path.relative(PROVER_SITE, file).split(path.sep).join("/")}`
    ] = file;
  }
  return files;
}

/** Playwright's Chromium, or the browser `ENGINE` names: `firefox` or `webkit`. `ROAD_BROWSER` points to another program. */
export const openBrowser = () =>
  playwright[process.env.ENGINE ?? "chromium"].launch({
    headless: true,
    ...(process.env.ROAD_BROWSER
      ? { executablePath: process.env.ROAD_BROWSER }
      : {}),
  });

/** Opens `url` in a cold browser and returns the page's result (`window[name]`) and the hosts it contacted. */
export async function runPage(url, name, timeoutMs) {
  const browser = await openBrowser();
  const hosts = {};
  try {
    const context = await browser.newContext();
    context.on("request", (request) => {
      const { protocol, host } = new URL(request.url());
      if (/^https?:$/.test(protocol)) hosts[host] = (hosts[host] ?? 0) + 1;
    });
    const page = await context.newPage();
    page.on("websocket", (socket) => {
      const { host } = new URL(socket.url());
      hosts[host] = (hosts[host] ?? 0) + 1;
    });
    if (process.env.VERBOSE)
      page.on("console", (message) => console.error("page:", message.text()));
    const broken = new Promise((ok) =>
      page.on("pageerror", (e) => ok({ error: `page: ${e.message}` })),
    );
    await page.goto(url);
    const result = await Promise.race([
      broken,
      page
        .waitForFunction((key) => window[key] !== undefined, name)
        .then(() => page.evaluate((key) => window[key], name)),
      new Promise((ok) =>
        setTimeout(ok, timeoutMs, {
          error: `no result within ${timeoutMs} ms`,
        }),
      ),
    ]);
    return { result, hosts };
  } finally {
    await browser.close();
  }
}

export async function directRpc(method, params) {
  const response = await fetch(RPC_URL, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
  });
  return (await response.json()).result;
}

export function report(facts, checks) {
  console.log(JSON.stringify(facts));
  for (const [name, ok] of Object.entries(checks))
    console.log(`${ok ? "true " : "FALSE"} ${name}`);
  process.exit(Object.values(checks).every(Boolean) ? 0 : 1);
}
