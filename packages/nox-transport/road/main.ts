// One page, both needs: a threaded prover (cross-origin isolation) and the transport worker (a hidden frame that dials
// an entry node over WebRTC). It proves a test wallet's deposit while a read is in flight.
// Query: ?rpc=<url>&pool=<address>&block=<hex>&threads=8
import "./globals.js";
import { toBeHex, ZeroAddress } from "ethers";
import { BrowserProver, parseProverManifest } from "@hisoka/prover/browser";
import {
  addressGenerationKey,
  incomingViewingKey,
  SeedRoot,
} from "@hisoka/wallets/keys";
import { assetId, fixedBase } from "@hisoka/wallets/note";
import {
  DepositLane,
  InMemoryDepositCounters,
  issueAddress,
  laneAfterSeedRestore,
} from "@hisoka/wallets/state";
import { assembleDeposit, depositStatement } from "@hisoka/wallets/tx";
import { startWorker } from "../src/worker.js";

const q = new URLSearchParams(location.search);
const need = (name: string): string => {
  const value = q.get(name);
  if (value === null) throw new Error(`missing ?${name}=`);
  return value;
};

declare const __PROVER_MANIFEST__: unknown;

const TEST_PHRASE =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

/** A deposit of a test wallet to itself, assembled in the page: it is proved here and sent nowhere. */
async function testDeposit(chainId: bigint) {
  const pool = need("pool");
  const spending = await (
    await SeedRoot.fromMnemonic(TEST_PHRASE)
  ).account(0n, null);
  const to = await issueAddress(
    addressGenerationKey(await incomingViewingKey(spending.fullViewingKey)),
    spending.recovery(pool),
    chainId,
    0n,
    null,
  );
  const lane = DepositLane.open(
    new InMemoryDepositCounters(),
    laneAfterSeedRestore([]),
    null,
  );
  return assembleDeposit({
    spending,
    at: { chainId, pool, submitter: ZeroAddress, expiry: 0n },
    compliance: await fixedBase(0xc0ffeen),
    to,
    keystore: null,
    reservation: await lane.reserve(),
    assetId: assetId(BigInt(pool), chainId),
    value: 1n,
  });
}

async function run() {
  const t0 = performance.now();
  const at = () => Math.round(performance.now() - t0);
  const worker = startWorker(
    new URL("/anon-rpc-worker.js", location.href).href,
  );
  const logs: string[] = [];
  void (async () => {
    for (;;) {
      const entry = await worker.acceptLog();
      logs.push(JSON.stringify(entry).slice(0, 300));
    }
  })().catch(() => undefined);
  await worker.ready;
  const readyMs = at();

  const rpc = async (method: string, params: unknown[]): Promise<unknown> => {
    const res = await worker.fetch(need("rpc"), {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
    });
    return ((await res.json()) as { result?: unknown }).result;
  };
  const reads = async () => ({
    chainId: await rpc("eth_chainId", []),
    code: await rpc("eth_getCode", [need("pool"), need("block")]),
    leaves: await rpc("eth_call", [
      { to: need("pool"), data: need("data") },
      need("block"),
    ]),
  });
  const before = await reads();
  const readMs = at();

  const threads = Number(q.get("threads") ?? "8");
  const prover = new BrowserProver({
    files: `${location.origin}/prover`,
    manifest: parseProverManifest(__PROVER_MANIFEST__),
    threads,
  });
  await prover.warmUp();
  const deposit = await testDeposit(BigInt(before.chainId as string));
  // A read stays in flight while the prover holds every thread.
  const during = reads();
  const p0 = performance.now();
  const proof = await prover.deposit(deposit.witness);
  const proveMs = Math.round(performance.now() - p0);
  const own = depositStatement(deposit).map((word) => toBeHex(word, 32));
  const proved =
    proof.verified &&
    proof.publicInputs.length === own.length &&
    proof.publicInputs.every((word, i) => word.toLowerCase() === own[i]);
  await prover.close();
  const after = await during;
  worker.close();
  return {
    isolated: crossOriginIsolated,
    ready: true,
    proved,
    threads,
    readyMs,
    readMs,
    proveMs,
    totalMs: at(),
    before,
    after,
    logs,
  };
}

declare global {
  interface Window {
    roadResult: Promise<unknown>;
  }
}
window.roadResult = run().catch((e: unknown) => ({
  isolated: crossOriginIsolated,
  error: e instanceof Error ? `${e.message}\n${e.stack ?? ""}` : String(e),
}));
