// What the chain shows of the fork run's paid send: one settled execution at the run's EntryPoint, the transaction the
// page's wallet named, sent by the mesh's exit, which landed a private send and took its fee from a note.
// Usage: node scripts/fork-run/paid-send.mjs <nox record.json> <mesh.json> <browser.json> <out.json>
// Env: FORK_RUN_RPC
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { Interface, JsonRpcProvider, getAddress } from "ethers";

class PaidSendError extends Error {
  name = "PaidSendError";
}

const [recordFile, meshFile, browserFile, out] = process.argv.slice(2);
const rpc = process.env.FORK_RUN_RPC;
if (!recordFile || !meshFile || !browserFile || !out || !rpc)
  throw new PaidSendError(
    "usage: FORK_RUN_RPC=<url> paid-send.mjs <nox record.json> <mesh.json> <browser.json> <out.json>",
  );
const read = (file) => JSON.parse(readFileSync(file, "utf8"));
const artifacts = join(
  dirname(fileURLToPath(import.meta.url)),
  "../../artifacts/contracts",
);
const abi = (path) => new Interface(read(join(artifacts, path)).abi);
function check(label, got, want) {
  if (String(got) !== String(want))
    throw new PaidSendError(
      `${label}: got ${String(got)}, want ${String(want)}`,
    );
  console.log(`  ok  ${label}: ${String(got)}`);
}

const record = read(recordFile);
const { exit } = read(meshFile);
const { paidSend } = read(browserFile);
const { noxEntryPoint, darkPool } = record.contracts;
const entryPoint = abi("nox/NoxEntryPoint.sol/NoxEntryPoint.json");
const pool = abi("DarkPool.sol/DarkPool.json");
const chain = new JsonRpcProvider(rpc, undefined, { staticNetwork: true });
try {
  const settled = await chain.getLogs({
    address: noxEntryPoint,
    topics: [entryPoint.getEvent("PaidExecutionSettled").topicHash],
    fromBlock: record.noxStartBlock,
    toBlock: "latest",
  });
  check("executions settled at the run's EntryPoint", settled.length, 1);
  const { args } = entryPoint.parseLog(settled[0]);
  check(
    "the settled transaction is the one the page's wallet named",
    settled[0].transactionHash,
    paidSend.txHash,
  );
  const receipt = await chain.getTransactionReceipt(settled[0].transactionHash);
  check("the paid send: status", receipt.status, 1);
  check("the paid send's sender is the mesh's exit", receipt.from, exit);
  check(
    "it entered at the EntryPoint",
    getAddress(receipt.to),
    getAddress(noxEntryPoint),
  );
  check("the exit the settlement pays", args.exit, exit);
  const events = receipt.logs
    .filter((l) => getAddress(l.address) === getAddress(darkPool))
    .map((l) => pool.parseLog(l)?.name);
  const count = (name) => events.filter((e) => e === name).length;
  check(
    "notes it spent: the sent one and the fee's",
    count("NullifierSpent"),
    2,
  );
  check("payments it made in the pool", count("NewPrivateMemo"), 1);
  check("notes it left as change", count("NewNote"), 2);
  check(
    "the exit's and the network's fee are what the wallet's note paid",
    args.exitFee + args.networkFee,
    paidSend.fee,
  );
  writeFileSync(
    out,
    `${JSON.stringify(
      {
        txHash: receipt.hash,
        from: receipt.from,
        blockNumber: receipt.blockNumber,
        gasUsed: receipt.gasUsed.toString(),
        exitFee: args.exitFee.toString(),
        networkFee: args.networkFee.toString(),
        ...paidSend,
      },
      null,
      2,
    )}\n`,
  );
  console.log(`PAID SEND PASSED; ${receipt.hash}`);
} finally {
  chain.destroy();
}
