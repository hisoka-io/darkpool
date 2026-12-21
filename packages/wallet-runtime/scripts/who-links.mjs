// What a block explorer tells about the pool's spends: a root saved by a call of its own was asked for by a wallet whose
// note was newer than the last one, so the next spend under it spends one of the few leaves it added. Read only. Where
// all three transactions came from one account, the pool's history itself says whether the guess is right.
//
// Usage: node scripts/who-links.mjs   (after `pnpm build`)
import { JsonRpcProvider } from "ethers";
import { DEFAULT_LOG_SPAN, HOWL_SEPOLIA } from "@hisoka/wallet-runtime/client";
import { DARK_POOL_INTERFACE } from "@hisoka/wallet-runtime";

const { config, rpcUrls } = HOWL_SEPOLIA;
const node = new JsonRpcProvider(rpcUrls[0], config.chainId, {
  staticNetwork: true,
  batchMaxCount: 1,
});
const head = await node.getBlockNumber();
const logs = [];
for (let from = config.startBlock; from <= head; from += DEFAULT_LOG_SPAN)
  logs.push(
    ...(await node.getLogs({
      address: config.pool,
      fromBlock: from,
      toBlock: Math.min(head, from + DEFAULT_LOG_SPAN - 1),
    })),
  );
const events = logs.flatMap((l) => {
  const e = DARK_POOL_INTERFACE.parseLog(l);
  return e === null
    ? []
    : [{ name: e.name, args: e.args, tx: l.transactionHash }];
});
const senders = new Map();
for (const tx of new Set(events.map((e) => e.tx)))
  senders.set(tx, await node.getTransaction(tx));

const ROOT = { withdraw: 9, privateTransfer: 7, join: 8, split: 7 };
const saves = events.filter((e) => e.name === "CheckpointSaved");
const short = (hex) => hex.slice(0, 10);
let named = 0;
let right = 0;
let spends = 0;
for (const [hash, tx] of senders) {
  const call = DARK_POOL_INTERFACE.parseTransaction({ data: tx.data });
  if (call === null || ROOT[call.name] === undefined) continue;
  spends++;
  const root = call.args[1][ROOT[call.name]];
  const i = saves.findIndex((s) => s.args.root === root);
  const asked =
    i > 0 &&
    !events.some((e) => e.tx === saves[i].tx && e.name === "SenderRecord");
  if (!asked) {
    console.log(`${call.name} ${short(hash)}: under a root nobody asked for`);
    continue;
  }
  const from = [
    ...new Set(
      events
        .filter(
          (e) =>
            (e.name === "NewNote" || e.name === "NewPrivateMemo") &&
            e.args.leafIndex >= saves[i - 1].args.leafCount &&
            e.args.leafIndex < saves[i].args.leafCount,
        )
        .map((e) => e.tx),
    ),
  ];
  if (from.length !== 1) {
    console.log(`${call.name} ${short(hash)}: one of ${from.length} actions`);
    continue;
  }
  named++;
  const origin = senders.get(from[0]);
  const same =
    origin.from === tx.from && senders.get(saves[i].tx).from === tx.from;
  if (same) right++;
  const what = DARK_POOL_INTERFACE.parseTransaction({ data: origin.data }).name;
  console.log(
    `${call.name} ${short(hash)}: spends what ${what} ${short(from[0])} made; the senders ${same ? "agree" : "do not agree"}`,
  );
}
console.log(
  `block ${head}: ${spends} spends, ${named} tied to one earlier action, ${right} of those sent by the same account`,
);
