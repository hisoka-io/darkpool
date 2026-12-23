// All five note circuits proved in the page: the client runs shield, pay, split, join and cash out against the pool in
// memory (src/__tests__/fixtures/simPool.ts) with the browser prover. Each proof is checked under its circuit's pinned
// key, and once more with a byte flipped; packages/evm-contracts/scripts/browser-check holds the proofs to the
// Solidity verifiers.
import { Wallet } from "ethers";
import { BrowserProver } from "@hisoka/prover/browser";
import { HowlClient } from "@hisoka/wallet-runtime/browser";
import { SeedRoot } from "@hisoka/wallets/keys";
import {
  SIM_CHAIN_ID,
  SIM_KEYSTORE,
  SIM_POOL,
  SIM_START_BLOCK,
  SIM_TOKEN,
  SimChain,
  SimNode,
  simProver,
} from "../../src/__tests__/fixtures/simPool.ts";
import { proverSite } from "./proverSite.js";

const PHRASE =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const hex = (bytes) =>
  Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");

export async function run(query, log) {
  const threads = Number(query.get("threads"));
  const prover = new BrowserProver({ ...proverSite(), threads });
  const t0 = performance.now();
  await prover.warmUp();
  const warmUpMs = performance.now() - t0;
  log(`warm in ${warmUpMs.toFixed(0)} ms, isolated ${crossOriginIsolated}`);

  const proofs = [];
  const recorded = Object.fromEntries(
    ["deposit", "transfer", "split", "join", "withdraw"].map((circuit) => [
      circuit,
      async (witness) => {
        const start = performance.now();
        const proved = await prover[circuit](witness);
        const ms = performance.now() - start;
        const want = (await simProver[circuit](witness)).publicInputs;
        if (JSON.stringify(proved.publicInputs) !== JSON.stringify(want))
          throw new Error(`${circuit}: the proof states other public inputs`);
        const flipped = Uint8Array.from(proved.proof);
        flipped[flipped.length >> 1] ^= 1;
        proofs.push({
          circuit,
          ms,
          proof: hex(proved.proof),
          publicInputs: proved.publicInputs,
          accepted: await prover.verify(circuit, proved),
          flippedAccepted: await prover.verify(circuit, {
            proof: flipped,
            publicInputs: proved.publicInputs,
          }),
        });
        log(`${circuit} proved in ${ms.toFixed(0)} ms`);
        return proved;
      },
    ]),
  );

  const chain = await SimChain.start();
  const node = new SimNode(chain);
  const signer = Wallet.createRandom().connect(node);
  chain.mint(SIM_TOKEN, signer.address, 1_000n);
  const client = await HowlClient.open({
    provider: node,
    signer,
    config: {
      chainId: SIM_CHAIN_ID,
      pool: SIM_POOL,
      keystore: SIM_KEYSTORE,
      startBlock: SIM_START_BLOCK,
    },
    seed: await SeedRoot.fromMnemonic(PHRASE),
    prover: recorded,
    logSpan: 1_000,
    receiptPollMs: 5,
    receiptTimeoutMs: 10_000,
    log,
  });
  const unspent = async () => HowlClient.unspent(await client.sync());
  await client.deposit(SIM_TOKEN, 100n);
  const [shielded] = await unspent();
  const own = await client.nextAddress(await client.sync());
  await client.transfer(shielded.leafIndex, own.address, 30n, [1n, 2n]);
  const change = (await unspent()).find((n) => n.note.value === 70n);
  await client.split(change.leafIndex, 20n);
  const parts = (await unspent()).filter((n) => n.note.value !== 30n);
  await client.join(parts[0].leafIndex, parts[1].leafIndex);
  const joined = (await unspent()).find((n) => n.note.value === 70n);
  const to = Wallet.createRandom().address;
  await client.withdraw(joined.leafIndex, 60n, to);
  if (chain.balanceOf(SIM_TOKEN, to) !== 60n)
    throw new Error("the cash out did not arrive");
  await prover.close();
  return { threads, isolated: crossOriginIsolated, warmUpMs, proofs };
}
