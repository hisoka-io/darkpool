// Checks the road page from outside: isolated, ready and proved must be true, every read must equal a direct read at
// the same block, and the page may contact no host but its own.
// Usage: node road/run.mjs
//   env: PROVER_SITE (the folder of the prover's files), PORT (18900), ROAD_BROWSER, THREADS (8), RPC, POOL,
//   NO_ISOLATION=1 (shows the check failing)
import { id } from "ethers";
import {
  directRpc,
  proverFiles,
  report,
  RPC_URL,
  runPage,
  servePages,
} from "./serve.mjs";

const { env } = process;
const pool = env.POOL ?? "0x17621323035148285F78638da2E28312f92D6250";

const pages = await servePages({
  port: Number(env.PORT ?? "18900"),
  isolated: env.NO_ISOLATION !== "1",
  files: proverFiles(),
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
