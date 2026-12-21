// Runs the sync page: ten syncs with the switch on, each equal to a direct one at the same block.
// Usage: node road/sync.mjs <deployment record>   env: PORT (18900), N (10), SPAN (50000), RPC, CHROMIUM
import fs from "node:fs";
import { report, RPC_URL, runPage, servePages } from "./serve.mjs";

const { contracts, meta } = JSON.parse(fs.readFileSync(process.argv[2]));
const n = Number(process.env.N ?? "10");
const pages = await servePages({ port: Number(process.env.PORT ?? "18900") });
const query = new URLSearchParams({
  rpc: RPC_URL,
  spare: process.env.SPARE ?? "https://rpc.sepolia.ethpandaops.io",
  pool: contracts.darkPool,
  keystore: contracts.keystore,
  from: meta.startBlock,
  n,
  span: process.env.SPAN ?? "50000",
});
const { result, hosts } = await runPage(
  `${pages.origin}/sync.html?${query}`,
  "syncResult",
  n * 60_000,
);
pages.close();
const rounds = result.rounds ?? [];
report(
  {
    ms: rounds.map((r) => r.ms),
    bytes: rounds[0]?.bytes,
    spared: result.spared,
    states: result.states,
    hosts,
    error: result.error,
  },
  {
    [`${n} syncs`]: rounds.length === n,
    "each equals the direct sync":
      rounds.length > 0 && rounds.every((r) => r.equal),
    "history is not empty":
      rounds.length > 0 && rounds.every((r) => r.bytes > 500),
    closed: result.closed === "closed",
  },
);
