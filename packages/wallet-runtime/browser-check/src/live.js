// One wallet action per page load on a deployed pool. run-live.mjs hands over the job (RPC URL, key, phrase, action)
// through `howlJob`, so none of it sits in the page's address, and hears each transaction hash through `howlSay` as soon
// as the node returns it.
import {
  JsonRpcProvider,
  NonceManager,
  VoidSigner,
  Wallet,
  ZeroAddress,
} from "ethers";
import { BrowserProver } from "@hisoka/prover/browser";
import { HowlClient } from "@hisoka/wallet-runtime/browser";
import { decodeAddress, encodeAddress, SeedRoot } from "@hisoka/wallets/keys";
import { assetId } from "@hisoka/wallets/note";
import { noirWasm } from "./noir.js";

const LOG_SPAN = 50_000;
const POLL_MS = 1_000;
const RECEIPT_TIMEOUT_MS = 300_000;

class CountingProvider extends JsonRpcProvider {
  calls = {};
  _send(payload) {
    for (const { method } of [payload].flat())
      this.calls[method] = (this.calls[method] ?? 0) + 1;
    return super._send(payload);
  }
}

/** Counts its nonces itself, so a node one block behind cannot repeat one. */
class Sender extends NonceManager {
  hashes = [];
  async sendTransaction(tx) {
    const sent = await super.sendTransaction(tx);
    this.hashes.push(sent.hash);
    await window.howlSay(`  sent ${sent.hash}`);
    return sent;
  }
}

/** Every call this check makes on the client, by amount. */
function walletOver(client, token, chainId) {
  const asset = assetId(BigInt(token), chainId);
  const held = async () => {
    const state = await client.sync();
    const notes = HowlClient.unspent(state).filter(
      (n) => n.note.assetId === asset,
    );
    return { state, notes };
  };
  const covering = async (amount) => {
    const [note] = (await held()).notes
      .filter((n) => n.note.value >= amount)
      .sort((a, b) => (a.note.value < b.note.value ? -1 : 1));
    if (note === undefined) throw new Error(`no single note covers ${amount}`);
    return note.leafIndex;
  };
  return {
    async read() {
      const { state, notes } = await held();
      return {
        address: await encodeAddress((await client.nextAddress(state)).address),
        balance: notes.reduce((sum, n) => sum + n.note.value, 0n).toString(),
        heldApart: state.restored.heldApart.length,
      };
    },
    shield: async (amount) => [await client.deposit(token, amount)],
    // The client refuses to pay from a note older than the session, so a split makes a new one first.
    async pay(amount, to) {
      const halves = await client.split(await covering(amount), amount);
      const part = (await held()).notes.find(
        (n) => n.leaf === halves.minted[0].leaf,
      );
      const payee = await decodeAddress(to);
      return [
        halves,
        await client.transfer(part.leafIndex, payee, amount, [0n, 0n]),
      ];
    },
    withdraw: async (amount, to) => [
      await client.withdraw(await covering(amount), amount, to),
    ],
  };
}

export async function run(_query, log) {
  const job = await window.howlJob();
  const chainId = BigInt(job.config.chainId);
  const provider = new CountingProvider(job.rpcUrl, undefined, {
    staticNetwork: true,
    cacheTimeout: -1,
    pollingInterval: POLL_MS,
  });
  const signer =
    job.key === undefined
      ? new VoidSigner(ZeroAddress, provider)
      : new Sender(new Wallet(job.key, provider));

  const prover = new BrowserProver({ noirWasm });
  const proofs = [];
  const timed = Object.fromEntries(
    ["deposit", "transfer", "split", "join", "withdraw"].map((circuit) => [
      circuit,
      async (witness) => {
        const start = performance.now();
        const proved = await prover[circuit](witness);
        proofs.push({ circuit, ms: performance.now() - start });
        if (job.flipProof) proved.proof[proved.proof.length >> 1] ^= 1;
        return proved;
      },
    ]),
  );
  const client = await HowlClient.open({
    provider,
    signer,
    config: { ...job.config, chainId },
    seed: await SeedRoot.fromMnemonic(job.phrase),
    prover: timed,
    logSpan: LOG_SPAN,
    receiptPollMs: POLL_MS,
    receiptTimeoutMs: RECEIPT_TIMEOUT_MS,
    log,
  });
  const wallet = walletOver(client, job.token, chainId);
  // A new session knows of no landed block, so it waits here for the last one the check saw.
  while (Number(await provider.send("eth_blockNumber", [])) < job.minBlock)
    await new Promise((ok) => setTimeout(ok, POLL_MS));

  let warmUpMs = 0;
  let landed = [];
  const start = performance.now();
  if (job.action !== "sync") {
    await prover.warmUp();
    warmUpMs = performance.now() - start;
    landed = await wallet[job.action](BigInt(job.amount), job.to);
  }
  const actionMs = performance.now() - start - warmUpMs;
  const calls = { ...provider.calls };
  const synced = performance.now();
  const state = await wallet.read();
  const syncMs = performance.now() - synced;

  const names = new Map(landed.map((l) => [l.txHash, l.action]));
  const transactions = await Promise.all(
    (signer.hashes ?? []).map(async (hash) => {
      const { blockNumber, gasUsed, to } = await provider.waitForTransaction(
        hash,
        1,
        RECEIPT_TIMEOUT_MS,
      );
      const helper = to === job.token ? "approve" : "checkpoint";
      return {
        hash,
        blockNumber,
        name: names.get(hash) ?? helper,
        gasUsed: Number(gasUsed),
      };
    }),
  );
  await prover.close();
  provider.destroy();
  return { ...state, warmUpMs, actionMs, syncMs, proofs, transactions, calls };
}
