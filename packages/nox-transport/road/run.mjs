// Serves the road page with the two isolation headers and checks it from outside: isolated, ready and proved must be
// true, every read must equal a direct read at the same block, and the page may contact no host but its own.
// Usage: node road/run.mjs <artifacts dir with withdraw.json and withdraw.inputs.json>
//   env: PORT (18900), CHROMIUM, SRS_DIR (~/.howl-srs), THREADS (8), RPC, POOL, NO_ISOLATION=1 (shows the check failing)
import fs from "node:fs";
import http from "node:http";
import { createRequire } from "node:module";
import os from "node:os";
import path from "node:path";
import { id } from "ethers";
import { chromium } from "playwright-core";

const env = process.env;
const here = import.meta.dirname;
const artifacts = path.resolve(process.argv[2] ?? env.ARTIFACTS ?? "");
const port = Number(env.PORT ?? "18900");
const rpcUrl = env.RPC ?? "https://ethereum-sepolia-rpc.publicnode.com";
const pool = env.POOL ?? "0x17621323035148285F78638da2E28312f92D6250";
const srs = env.SRS_DIR ?? path.join(os.homedir(), ".howl-srs");
const worker = createRequire(import.meta.url).resolve(
  "@hisoka-io/anon-rpc-worker/dist/anon-rpc-worker.js",
);
const files = {
  "/anon-rpc-worker.js": worker,
  "/crs/g1_compressed.dat": path.join(srs, "bn254_g1_compressed.dat"),
  "/crs/g2.dat": path.join(srs, "bn254_g2.dat"),
  "/crs/grumpkin_g1_v2.dat": path.join(srs, "grumpkin_g1_v2.flat.dat"),
  "/artifacts/withdraw.json": path.join(artifacts, "withdraw.json"),
  "/artifacts/withdraw.inputs.json": path.join(
    artifacts,
    "withdraw.inputs.json",
  ),
};
const types = {
  ".html": "text/html",
  ".js": "text/javascript",
  ".json": "application/json",
  ".wasm": "application/wasm",
};

const server = http.createServer((req, res) => {
  const { pathname } = new URL(req.url, "http://x");
  const file =
    files[pathname] ??
    path.join(
      here,
      "dist",
      path.normalize(pathname === "/" ? "/index.html" : pathname),
    );
  if (!fs.existsSync(file)) return res.writeHead(404).end();
  const range = /^bytes=(\d+)-(\d+)$/.exec(req.headers.range ?? "");
  const size = fs.statSync(file).size;
  const end = range ? Math.min(Number(range[2]), size - 1) : size - 1;
  const start = range ? Number(range[1]) : 0;
  res.writeHead(range ? 206 : 200, {
    "content-type": types[path.extname(file)] ?? "application/octet-stream",
    "content-length": end - start + 1,
    ...(range ? { "content-range": `bytes ${start}-${end}/${size}` } : {}),
    ...(env.NO_ISOLATION === "1"
      ? {}
      : {
          "cross-origin-opener-policy": "same-origin",
          "cross-origin-embedder-policy": "require-corp",
        }),
  });
  fs.createReadStream(file, { start, end }).pipe(res);
});
await new Promise((ok) => server.listen(port, "127.0.0.1", ok));

const direct = async (method, params) => {
  const res = await fetch(rpcUrl, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
  });
  return (await res.json()).result;
};
const block = await direct("eth_blockNumber", []);
const data = id("getNextLeafIndex()").slice(0, 10);

const browser = await chromium.launch({
  headless: true,
  executablePath:
    env.CHROMIUM ??
    path.join(
      os.homedir(),
      ".cache/ms-playwright/chromium-1228/chrome-linux64/chrome",
    ),
});
const hosts = new Map();
let result;
try {
  const context = await browser.newContext();
  context.on("request", (r) => {
    const u = new URL(r.url());
    if (/^https?:$/.test(u.protocol))
      hosts.set(u.host, (hosts.get(u.host) ?? 0) + 1);
  });
  const page = await context.newPage();
  page.on("console", (m) => env.VERBOSE && console.error("page:", m.text()));
  const query = new URLSearchParams({
    rpc: rpcUrl,
    pool,
    block,
    data,
    threads: env.THREADS ?? "8",
  });
  await page.goto(`http://127.0.0.1:${port}/?${query}`);
  result = await Promise.race([
    page.evaluate(() => window.roadResult),
    new Promise((ok) =>
      setTimeout(ok, 150_000, { error: "no result within 150 s" }),
    ),
  ]);
} finally {
  await browser.close();
  server.close();
}
const want = JSON.stringify({
  chainId: await direct("eth_chainId", []),
  code: await direct("eth_getCode", [pool, block]),
  leaves: await direct("eth_call", [{ to: pool, data }, block]),
});
const checks = {
  isolated: result.isolated === true,
  ready: result.ready === true,
  proved: result.proved === true,
  "reads equal direct": JSON.stringify(result.before) === want,
  "reads while proving equal direct": JSON.stringify(result.after) === want,
  "no other host": [...hosts.keys()].every((h) => h === `127.0.0.1:${port}`),
};
if (env.REPORT)
  fs.writeFileSync(
    env.REPORT,
    JSON.stringify({ result, hosts: [...hosts] }, null, 1),
  );
const { readyMs, readMs, proveMs, totalMs, threads } = result;
console.log(
  JSON.stringify({
    block: Number(block),
    leaves: result.before?.leaves,
    threads,
    readyMs,
    readMs,
    proveMs,
    totalMs,
    hosts: [...hosts],
  }),
);
if (result.error) console.log(`error: ${result.error}`);
for (const [name, ok] of Object.entries(checks))
  console.log(`${ok ? "true " : "FALSE"} ${name}`);
process.exit(Object.values(checks).every(Boolean) ? 0 : 1);
