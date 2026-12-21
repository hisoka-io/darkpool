// Writes the live pool's finalized rows to a file a page serves to new visitors, so a first visit reads the newest blocks
// alone. Read only, and checked against the chain before it is written; a wallet that takes the file checks it again.
// Needs a build first.
//
// Usage: node scripts/pool-rows.mjs <out.json>
import { writeFileSync } from "node:fs";
import { JsonRpcProvider, Wallet } from "ethers";
import { SeedRoot } from "@hisoka/wallets/keys";
import {
  DEFAULT_LOG_SPAN,
  HOWL_SEPOLIA,
  HowlClient,
  poolRowsIn,
} from "@hisoka/wallet-runtime/client";
import { MemoryStore } from "@hisoka/wallet-runtime";

const out = process.argv[2];
if (out === undefined) {
  console.error("usage: node scripts/pool-rows.mjs <out.json>");
  process.exit(2);
}
const { config, rpcUrls } = HOWL_SEPOLIA;
const [provider, spare] = rpcUrls.map(
  (url) =>
    new JsonRpcProvider(url, config.chainId, {
      staticNetwork: true,
    }),
);
const refuse = () => Promise.reject(new Error("this script proves nothing"));
const store = new MemoryStore();
const client = await HowlClient.open({
  provider,
  spare,
  config,
  seed: await SeedRoot.fromMnemonic(Wallet.createRandom().mnemonic.phrase),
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
  log: console.error,
});
const { tree } = await client.sync();
const rows = poolRowsIn(store.rows);
writeFileSync(out, JSON.stringify(rows));
console.log(
  `${out}: ${rows.length} rows of storage over ${tree.nextLeafIndex} leaves, ${JSON.stringify(rows).length} bytes`,
);
process.exit(0);
