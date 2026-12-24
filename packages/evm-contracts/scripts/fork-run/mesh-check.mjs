// One read through the fork run's Nox mesh: the client finds the three registered nodes, sends eth_chainId and
// eth_blockNumber through them to the exit, and the answers must be the fork's own. The mesh must also offer its exit
// for paid execution.
// Usage: node scripts/fork-run/mesh-check.mjs <mesh_info.json> <nox record.json> <out.json>
// Env: NOX_SDK_DIR (a built nox-sdk checkout), FORK_RUN_RPC
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { JsonRpcProvider, getAddress } from "ethers";

class MeshError extends Error {
  name = "MeshError";
}

const [meshFile, recordFile, out] = process.argv.slice(2);
const need = (name) => {
  const value = process.env[name];
  if (!value) throw new MeshError(`set ${name}`);
  return value;
};
const TIMEOUT_MS = 120_000;
/** Blocks the fork may mine between the read through the mesh and the read beside it. */
const HEAD_SLACK = 30;

function check(label, got, want) {
  if (String(got) !== String(want))
    throw new MeshError(`${label}: got ${String(got)}, want ${String(want)}`);
  console.log(`  ok  ${label}: ${String(got)}`);
}

const mesh = JSON.parse(readFileSync(meshFile, "utf8"));
const record = JSON.parse(readFileSync(recordFile, "utf8"));
const [topology] = mesh.topology_urls;
if (typeof topology !== "string" || !topology.endsWith("/topology"))
  throw new MeshError("mesh_info.json names no topology URL");
const { NoxClient } = await import(
  pathToFileURL(join(need("NOX_SDK_DIR"), "packages/nox-client/dist/index.js"))
    .href
);
const chain = new JsonRpcProvider(need("FORK_RUN_RPC"), undefined, {
  staticNetwork: true,
});
const client = await NoxClient.connect({
  seeds: [topology.slice(0, -"/topology".length)],
  ethRpcUrl: mesh.rpc_url,
  registryAddress: record.contracts.noxRegistry,
  powDifficulty: 0,
  timeoutMs: TIMEOUT_MS,
  surbsPerRequest: 10,
});
try {
  const start = Date.now();
  const chainId = await client.rpcCall("eth_chainId", []);
  const ms = Date.now() - start;
  check(
    "chain id read through the mesh",
    BigInt(chainId),
    (await chain.getNetwork()).chainId,
  );
  const through = Number(BigInt(await client.rpcCall("eth_blockNumber", [])));
  const beside = await chain.getBlockNumber();
  check(
    "the block read through the mesh is the fork's head",
    beside - through >= 0 && beside - through <= HEAD_SLACK,
    true,
  );
  check(
    "the mesh's paid route pays the run's adapter",
    getAddress(mesh.payment_adapter_address),
    getAddress(record.contracts.howlPaymentAdapter),
  );
  check(
    "the mesh's paid route enters at the run's EntryPoint",
    getAddress(mesh.entry_point_address),
    getAddress(record.contracts.noxEntryPoint),
  );
  const exit = getAddress(mesh.selected_exit.address);
  writeFileSync(
    out,
    `${JSON.stringify({ topology, exit, chainIdThroughMesh: Number(BigInt(chainId)), blockThroughMesh: through, firstReadMs: ms }, null, 2)}\n`,
  );
  console.log(
    `MESH PASSED; first read through three nodes in ${ms} ms, exit ${exit}`,
  );
} finally {
  client.disconnect();
  chain.destroy();
}
// The client keeps a timer for minutes after it disconnects.
process.exit(0);
