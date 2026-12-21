// The wallet in a browser page, through the transport and the relayer: test money, a shield, then withdraws. Three ways:
//   default            on a local fork, switched off
//   READ=1             on Sepolia, switched on: opens the wallet and reads the pool, sends nothing
//   RELAYER_URL=<url>  on Sepolia, switched on, with the live relayer; spends the relayer's test money
// Passes only if the relayer sent every withdraw, the payee got the exact amount, the visitor's account sent nothing
// after the shield, and, switched on, the page itself asked no host but its own; the worker dials the entry nodes.
// Usage: tsx scripts/page-check.ts <deployment record>
//   env: N (withdraws: 2 on the fork, 5 live), PORT (18900), FORK_PORT, RELAYER_PORT, RPC, SPARE, SRS_DIR, CHROMIUM,
//   BLOCK_S (the fork's block time, 2; Sepolia's is 12), TRACE=1 (lists each request to an RPC server)
import { readdirSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { Contract, JsonRpcProvider } from "ethers";
import { runPage, servePages } from "../../nox-transport/road/serve.mjs";
import {
  check,
  config,
  fund,
  HUSD,
  relayerUrl,
  rpcUrl,
  run,
  say,
  startFork,
  startRelayer,
  until,
} from "./fork.js";

interface Seen {
  error?: string;
  isolated: boolean;
  read: { block: number; leaves: number; ms: number };
  visitor: string;
  payee: string;
  nonce: number;
  openMs: number;
  withdraws: { txHash: string; block: number; ms: number }[];
  left: string[];
  seen: string[];
}

const { env } = process;
const onFork = env.READ !== "1" && env.RELAYER_URL === undefined;
const relayerAt = env.READ === "1" ? null : (env.RELAYER_URL ?? relayerUrl);
const n = Number(env.N ?? (onFork ? "2" : "5"));
const srs = env.SRS_DIR ?? join(homedir(), ".howl-srs");
const points = (prefix: string) =>
  join(srs, readdirSync(srs).find((f) => f.startsWith(prefix)) ?? "");

run("PAGE CHECK", async () => {
  const rpc = onFork
    ? rpcUrl
    : (env.RPC ?? "https://ethereum-sepolia-rpc.publicnode.com");
  let chain = new JsonRpcProvider(rpc, undefined, { staticNetwork: true });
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
    files: {
      "/crs/g1_compressed.dat": points("bn254_g1_compressed"),
      "/crs/g2.dat": points("bn254_g2"),
    },
  });
  const query = new URLSearchParams({
    mode: onFork ? "direct" : "nox",
    rpc,
    config: JSON.stringify({ ...config, chainId: String(config.chainId) }),
    token: HUSD,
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
  const wanted = onFork ? [rpcUrl, relayerUrl].map((u) => new URL(u).host) : [];
  check(
    onFork
      ? "off, the page contacted the server and the relayer"
      : "on, the page itself asked no host but its own",
    JSON.stringify(others.sort()) === JSON.stringify(wanted.sort()),
    others,
  );
  const pool = new Contract(
    config.pool,
    ["function getNextLeafIndex() view returns (uint256)"],
    chain,
  );
  const leaves = (await pool.getNextLeafIndex!({
    blockTag: result.read.block,
  })) as bigint;
  check(
    `the wallet read all ${leaves} notes in ${result.read.ms} ms`,
    BigInt(result.read.leaves) === leaves,
    result.read.leaves,
  );
  if (relayerAt === null) return;

  say(
    `open ${result.openMs} ms; from there to the first withdraw, then each withdraw: ${result.withdraws.map((w) => w.ms).join(", ")} ms`,
  );
  check(`${n} withdraws landed`, result.withdraws.length === n);
  check(
    "each within two minutes, the first with test money and shield within four",
    result.withdraws.every((w, i) => w.ms < (i === 0 ? 240_000 : 120_000)),
  );
  for (const { txHash } of result.withdraws) {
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
    result.left.reduce((sum, v) => sum + BigInt(v), 0n) ===
      90_000_000n - BigInt(n) * 10_000_000n,
    result.left,
  );
});
