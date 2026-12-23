// Reads a live pool twice with a throwaway wallet and counts the log calls: the first sync reads everything, the next
// one the tail. Read only: it signs and sends nothing. Needs a build first.
//
// Usage: node scripts/live-sync.mjs <config.json> <rpc url> [spare rpc url]
import { readFileSync } from "node:fs";
import { JsonRpcProvider, Wallet } from "ethers";
import { SeedRoot } from "@hisoka/wallets/keys";
import {
  DEFAULT_LOG_SPAN,
  HowlClient,
  poolConfigFromJson,
} from "@hisoka/wallet-runtime/client";
import { MemoryStore } from "@hisoka/wallet-runtime";

const FIRST_SYNC_CALLS = 6;
const NEXT_SYNC_CALLS = 2;

const [configFile, rpc, spare] = process.argv.slice(2);
if (rpc === undefined) {
  console.error(
    "usage: node scripts/live-sync.mjs <config.json> <rpc> [spare]",
  );
  process.exit(2);
}
let logCalls = 0;
class Counted extends JsonRpcProvider {
  async _send(payload) {
    for (const p of [payload].flat())
      if (p.method === "eth_getLogs") logCalls++;
    return super._send(payload);
  }
}
const phrase = Wallet.createRandom().mnemonic.phrase;
const store = new MemoryStore();
const config = poolConfigFromJson(readFileSync(configFile, "utf8"));
const refuse = () => Promise.reject(new Error("this script proves nothing"));
const open = async () =>
  HowlClient.open({
    provider: new Counted(rpc),
    ...(spare === undefined ? {} : { spare: new Counted(spare) }),
    signer: Wallet.createRandom(),
    config,
    seed: await SeedRoot.fromMnemonic(phrase),
    prover: {
      deposit: refuse,
      transfer: refuse,
      split: refuse,
      join: refuse,
      withdraw: refuse,
    },
    store,
    logSpan: DEFAULT_LOG_SPAN,
    receiptPollMs: 2_000,
    receiptTimeoutMs: 60_000,
    log: console.log,
  });
const counts = [];
for (const name of ["first sync", "next sync, new session"]) {
  logCalls = 0;
  const start = Date.now();
  const state = await (await open()).sync();
  counts.push(logCalls);
  console.log(
    `${name}: block ${state.block}, ${state.tree.nextLeafIndex} leaves, ${logCalls} log calls, ${Date.now() - start} ms`,
  );
}
const ok = counts[0] <= FIRST_SYNC_CALLS && counts[1] <= NEXT_SYNC_CALLS;
console.log(
  `live sync: ${ok ? "PASSED" : "FAILED"} (at most ${FIRST_SYNC_CALLS} and ${NEXT_SYNC_CALLS} log calls)`,
);
process.exit(ok ? 0 : 1);
