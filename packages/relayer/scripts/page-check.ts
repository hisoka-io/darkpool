// The wallet in a browser page and its worker, through the transport and the relayer. Three ways:
//   default            on a local fork, switched off: test money, a shield, then cash outs
//   READ=1             on Sepolia, switched on: opens the wallet, reads the pool, flips the switch and reads both ways
//   RELAYER_URL=<url>  on Sepolia, switched on, with the live relayer; spends the relayer's test money
// Passes only if the relayer sent every cash out, the payee got the exact amount, the visitor's account sent nothing
// after the shield, and, switched on, the page itself asked no host but its own; the worker dials the entry nodes.
// Usage: tsx scripts/page-check.ts
//   env: N (cash outs: 2 on the fork, 5 live), PORT (18900), FORK_PORT, RELAYER_PORT, RPC, SPARE, PROVER_SITE, ROAD_BROWSER,
//   BLOCK_S (the fork's block time, 2; Sepolia's is 12), TRACE=1 (lists each request to an RPC server)
import { execFileSync } from "node:child_process";
import { join } from "node:path";
import { Contract, JsonRpcProvider } from "ethers";
import {
  proverFiles,
  runPage,
  servePages,
} from "../../nox-transport/road/serve.mjs";
import {
  check,
  fund,
  HUSD,
  relayerUrl,
  rpcUrl,
  run,
  say,
  startFork,
  startRelayer,
  stateDir,
  until,
} from "./fork.js";

interface Seen {
  error?: string;
  isolated: boolean;
  openMs: number;
  reads: { block: number; held: string; ms: number }[];
  visitor: string;
  payee: string;
  nonce: number;
  cashOuts: { txHash: string; status: string; ms: number }[];
  seen: string[];
}

const { env } = process;
const onFork = env.READ !== "1" && env.RELAYER_URL === undefined;
const relayerAt = env.READ === "1" ? null : (env.RELAYER_URL ?? relayerUrl);
const n = Number(env.N ?? (onFork ? "2" : "5"));

/** The pool's older rows, as a page serves them, so a first visit reads the newest blocks alone. */
function rowsFile(): string {
  const file = join(stateDir, "howl-rows.json");
  const script = join(
    import.meta.dirname,
    "../../wallet-runtime/scripts/pool-rows.mjs",
  );
  say(execFileSync("node", [script, file], { encoding: "utf8" }).trim());
  return file;
}

run("PAGE CHECK", async () => {
  const rpc = onFork
    ? rpcUrl
    : (env.RPC ?? "https://ethereum-sepolia-rpc.publicnode.com");
  let chain = new JsonRpcProvider(rpc, undefined, { staticNetwork: true });
  const rows = rowsFile();
  if (onFork) {
    chain = await startFork();
    startRelayer();
  }
  let relayer = "";
  if (relayerAt !== null) {
    const info = await until(
      "the relayer",
      async () =>
        (await (await fetch(`${relayerAt}/v1/info`)).json()) as {
          relayer: string;
        },
    );
    relayer = info.relayer;
  }
  if (onFork) await fund(chain, relayer);

  const pages = await servePages({
    port: Number(env.PORT ?? "18900"),
    files: { ...proverFiles(), "/howl-rows.json": rows },
    // Switched on, the page needs no server but its own, so its policy names none.
    servers: onFork ? [rpcUrl, relayerUrl] : relayerAt === null ? [rpc] : [],
  });
  const query = new URLSearchParams({
    mode: onFork ? "direct" : "nox",
    rpc,
    n: String(n),
  });
  if (relayerAt !== null) query.append("relayer", relayerAt);
  if (env.TRACE === "1") query.append("trace", "1");
  if (!onFork)
    query.append("spare", env.SPARE ?? "https://rpc.sepolia.ethpandaops.io");
  const { result, hosts } = (await runPage(
    `${pages.origin}/wallet.html?${query}`,
    "walletResult",
    120_000 + n * 120_000,
  )) as { result: Seen; hosts: Record<string, number> };
  pages.close();
  if (result.error !== undefined) throw new Error(result.error);
  for (const line of result.seen) say(line);
  check("the page is isolated", result.isolated);
  const own = new URL(pages.origin).host;
  const others = Object.keys(hosts).filter((h) => h !== own);
  const wanted = onFork
    ? [rpcUrl, relayerUrl].map((u) => new URL(u).host)
    : relayerAt === null
      ? // The check flips the switch off once, for one read.
        [new URL(rpc).host]
      : [];
  check(
    onFork
      ? "off, the page asked the server and the relayer"
      : relayerAt === null
        ? "the page asked the server itself only while switched off"
        : "on, the page itself asked no host but its own",
    JSON.stringify(others.sort()) === JSON.stringify(wanted.sort()),
    others,
  );
  const head = await chain.getBlockNumber();
  check(
    `the wallet read the pool up to the newest blocks, in ${result.reads.map((r) => r.ms).join(", ")} ms`,
    result.reads.length > 0 && head - result.reads.at(-1)!.block < 20,
    result.reads.map((r) => r.block),
  );
  if (relayerAt === null) {
    check("on, off and on again", result.reads.length === 3);
    return;
  }

  say(
    `open ${result.openMs} ms; from there to the first cash out, then each cash out: ${result.cashOuts.map((w) => w.ms).join(", ")} ms`,
  );
  check(
    `${n} cash outs landed and were paid`,
    result.cashOuts.length === n &&
      result.cashOuts.every((w) => w.status === "paid"),
  );
  check(
    "each within two minutes, the first with test money and shield within four",
    result.cashOuts.every((w, i) => w.ms < (i === 0 ? 240_000 : 120_000)),
  );
  for (const { txHash } of result.cashOuts) {
    const [tx, receipt] = await Promise.all([
      chain.getTransaction(txHash),
      chain.getTransactionReceipt(txHash),
    ]);
    check(
      "the relayer sent it and it succeeded",
      tx?.from === relayer && receipt?.status === 1,
      tx?.from,
    );
  }
  const token = new Contract(
    HUSD,
    ["function balanceOf(address) view returns (uint256)"],
    chain,
  );
  const got = (await token.balanceOf!(result.payee)) as bigint;
  check("the payee got the exact amount", got === BigInt(n) * 10_000_000n, got);
  check(
    "the visitor's account sent nothing after the shield",
    (await chain.getTransactionCount(result.visitor)) === result.nonce,
  );
  check(
    "the wallet keeps the rest",
    BigInt(result.reads.at(-1)!.held) === 90_000_000n - BigInt(n) * 10_000_000n,
    result.reads.at(-1)!.held,
  );
});
