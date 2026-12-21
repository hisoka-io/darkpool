// Checks the road page from outside: isolated, ready and proved must be true, every read must equal a direct read at
// the same block, and the page may contact no host but its own.
// Usage: node road/run.mjs <dir with withdraw.json and withdraw.inputs.json>
//   env: PORT (18900), CHROMIUM, SRS_DIR (~/.howl-srs), THREADS (8), RPC, POOL, NO_ISOLATION=1 (shows the check failing)
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { id } from "ethers";
import { directRpc, report, RPC_URL, runPage, servePages } from "./serve.mjs";

const { env } = process;
const artifacts = path.resolve(process.argv[2] ?? env.ARTIFACTS ?? "");
const pool = env.POOL ?? "0x17621323035148285F78638da2E28312f92D6250";
const srs = env.SRS_DIR ?? path.join(os.homedir(), ".howl-srs");
const points = (prefix) =>
  path.join(srs, fs.readdirSync(srs).find((f) => f.startsWith(prefix)) ?? "");
const g1 = points("bn254_g1_compressed");
const curve = points("grumpkin");

const pages = await servePages({
  port: Number(env.PORT ?? "18900"),
  isolated: env.NO_ISOLATION !== "1",
  files: {
    "/crs/g1_compressed.dat": g1,
    "/crs/g2.dat": points("bn254_g2"),
    // The library asks for its own versioned name of the second curve's points.
    [`/crs/${path.basename(curve).replace(".flat", "")}`]: curve,
    "/artifacts/withdraw.json": path.join(artifacts, "withdraw.json"),
    "/artifacts/withdraw.inputs.json": path.join(
      artifacts,
      "withdraw.inputs.json",
    ),
  },
});
const block = await directRpc("eth_blockNumber", []);
const data = id("getNextLeafIndex()").slice(0, 10);
const query = new URLSearchParams({
  rpc: RPC_URL,
  pool,
  block,
  data,
  threads: env.THREADS ?? "8",
});
const { result, hosts } = await runPage(
  `${pages.origin}/?${query}`,
  "roadResult",
  150_000,
);
pages.close();
const want = JSON.stringify({
  chainId: await directRpc("eth_chainId", []),
  code: await directRpc("eth_getCode", [pool, block]),
  leaves: await directRpc("eth_call", [{ to: pool, data }, block]),
});
const { readyMs, readMs, proveMs, totalMs, threads, error } = result;
report(
  { block, threads, readyMs, readMs, proveMs, totalMs, hosts, error },
  {
    isolated: result.isolated === true,
    ready: result.ready === true,
    proved: result.proved === true,
    "reads equal direct": JSON.stringify(result.before) === want,
    "reads while proving equal direct": JSON.stringify(result.after) === want,
    "no other host": Object.keys(hosts).every((h) =>
      pages.origin.endsWith(`/${h}`),
    ),
  },
);
