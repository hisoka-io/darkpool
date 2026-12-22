// Parts of the road break while a real note is being spent, on a local fork. In every case the page's own fetch is never
// used, a note is spent by one transaction, and the wallet is told how it ended.
// Usage: tsx scripts/break-check.ts   env: as fork-check.ts
import { DARK_POOL_INTERFACE, POOL_STATEMENTS } from "@hisoka/wallet-runtime";
import { writeFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { createTransport, type MixWorker } from "@hisoka/nox-transport/testing";
import { keccak256, Wallet } from "ethers";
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
  stateDir,
  stop,
  until,
  wait,
} from "./fork.js";
import { noteWorth, openVisitor } from "./visitor.js";

async function main(): Promise<void> {
  const chain = await startFork();
  const forkedAt = await chain.getBlockNumber();
  let service = startRelayer();

  // Stands in for the mixnet, which cannot reach a server on this machine: the same requests, and one planned fault.
  let fault: ((path: string) => Promise<void>) | null = null;
  let left = 0;
  const worker: MixWorker = {
    ready: Promise.resolve(),
    close: () => undefined,
    acceptLog: () => new Promise(() => undefined),
    fetch: async (input, init) => {
      const { anonOptions: _, ...plain } = init ?? {};
      const response = await fetch(input, plain);
      await fault?.(new URL(String(input)).pathname);
      return response;
    },
  };
  const transport = createTransport(
    { mode: "nox", relayerUrl, rpcUrls: [rpcUrl] },
    {
      startWorker: () => worker,
      pageFetch: () => {
        left++;
        return Promise.reject(new Error("left by the page"));
      },
      clock: { now: () => Date.now(), sleep: wait },
    },
  );
  const told: { at: number; relayer: string; spend: string }[] = [];
  transport.subscribe(({ relayer, spend }) =>
    told.push({ at: Date.now(), relayer, spend }),
  );
  await transport.ready;
  const relayer = transport.relayer!;
  const { relayer: address } = await until("the relayer", () => relayer.info());
  await fund(chain, address);

  const v = await openVisitor(transport, config, HUSD, () => undefined);
  const { txHashes } = await relayer.drip(v.wallet.address);
  for (const hash of txHashes)
    await until("the drip", () => chain.getTransactionReceipt(hash));
  await v.client.deposit(HUSD, 80_000_000n);
  say("shielded 80 hUSD");
  const payee = Wallet.createRandom().address;
  /** The relayer's transactions that carry the note of the last withdraw, reverted ones included. */
  const carriers = async () => {
    const { data } = v.relayed.filter((c) => c.data.length > 10).at(-1)!;
    const [, words] = DARK_POOL_INTERFACE.decodeFunctionData("withdraw", data);
    const [at] = POOL_STATEMENTS.withdraw.nullifiers;
    const note = (words[at!] as string).slice(2).toLowerCase();
    let found = 0;
    for (let n = await chain.getBlockNumber(); n > forkedAt; n--) {
      const block = await chain.getBlock(n, true);
      found += block!.prefetchedTransactions.filter(
        (tx) => tx.from === address && tx.data.toLowerCase().includes(note),
      ).length;
    }
    return found;
  };
  const toldWithin = (
    from: number,
    ms: number,
    is: (t: (typeof told)[number]) => boolean,
  ) => told.some((t) => t.at >= from && t.at - from <= ms && is(t));

  let from = Date.now();
  let dropped = 0;
  fault = async (path) => {
    if (path !== "/v1/submit" || dropped > 0) return;
    dropped++;
    from = Date.now();
    throw new Error("the answer was lost");
  };
  // The wallet saves a checkpoint first when a leaf waits, so wait until none does: the lost answer is the spend's.
  await until(
    "a saved checkpoint",
    async () => (await relayer.info()) && (await quiet()),
  );
  async function quiet(): Promise<boolean> {
    const count = await chain.getTransactionCount(address);
    await wait(8_000);
    return (await chain.getTransactionCount(address)) === count;
  }
  const first = await v.client.withdraw(
    await noteWorth(v.client, 80_000_000n),
    10_000_000n,
    payee,
  );
  check(
    "lost answer: the withdraw is found and reported",
    first.txHash.length === 66 && dropped === 1,
  );
  check(
    "lost answer: told within 20 s",
    toldWithin(from, 20_000, (t) => t.spend === "checking"),
  );
  check(
    "lost answer: one transaction for the note",
    (await carriers()) === 1,
    await carriers(),
  );

  await until("a quiet relayer", quiet);
  fault = async (path) => {
    if (path !== "/v1/submit") return;
    fault = null;
    from = Date.now();
    await stop(service, "SIGKILL");
    throw new Error("the relayer died");
  };
  const dying = v.client
    .withdraw(await noteWorth(v.client, 70_000_000n), 10_000_000n, payee)
    .catch((e: Error) => e);
  await until("the relayer to die", async () => fault === null, 60_000);
  await wait(6_000);
  check(
    "dead relayer: told within 20 s",
    toldWithin(from, 20_000, (t) => t.relayer === "unreachable"),
  );
  service = startRelayer();
  const second = await dying;
  check(
    "dead relayer: once it is back the withdraw is found",
    "txHash" in second,
    String(second),
  );
  check(
    "dead relayer: one transaction for the note",
    (await carriers()) === 1,
    await carriers(),
  );

  writeFileSync(join(stateDir, "pause"), "");
  from = Date.now();
  await relayer.info();
  check(
    "paused: told at once",
    toldWithin(from, 5_000, (t) => t.relayer === "paused"),
  );
  const held = await relayer.submit(v.relayed[0]!, {
    planId: "",
    nullifiers: [],
    commitments: [],
  });
  check(
    "paused: a landed note still gets its hash",
    held.status === "included",
    JSON.stringify(held),
  );
  const unseen = await relayer.status(keccak256("0x00"));
  check("paused: a call it never saw is unknown", unseen.state === "unknown");
  rmSync(join(stateDir, "pause"));

  check(
    "the payee got the exact amount",
    (await v.token.balanceOf!(payee)) === 20_000_000n,
  );
  check("nothing left by the page", left === 0, left);
  transport.close();
  void service;
}

run("BREAK CHECK", main);
