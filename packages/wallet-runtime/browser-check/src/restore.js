// How long a sync's local work takes: reading the pool's logs into a history, building the note tree and restoring the
// account from its seed. The page and Node run this same file, against the pool in memory
// (src/__tests__/fixtures/simPool.ts).
import { id } from "ethers";
import {
  addressGenerationKey,
  incomingViewingKey,
  SeedRoot,
  writeSenderRecord,
} from "@hisoka/wallets/keys";
import { EMPTY_ROOT } from "@hisoka/wallets/keystore";
import { packParents } from "@hisoka/wallets/note";
import {
  issueAddress,
  noteTreeFromHistory,
  readPoolHistory,
  restoreAccount,
} from "@hisoka/wallets/state";
import {
  depositOutput,
  holderOf,
  mintPaymentOutput,
  ownedNullifier,
  paymentOutputOf,
  selfOutputOf,
} from "@hisoka/wallets/tx";
import {
  SIM_ASSET,
  SIM_CHAIN_ID,
  SIM_KEYSTORE,
  SIM_POOL,
  SIM_START_BLOCK,
  SimChain,
  SimNode,
} from "../../src/__tests__/fixtures/simPool.ts";

const PHRASE =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const DEPOSITOR = "0x00000000000000000000000000000000000000d1";
const RUNS = 3;

const openAccount = async (k) =>
  (await SeedRoot.fromMnemonic(PHRASE)).account(k, k === 0n ? null : k - 1n);

async function addressesOf(spending, count) {
  const gen = addressGenerationKey(
    await incomingViewingKey(spending.fullViewingKey),
  );
  const words = spending.recovery(SIM_POOL);
  const issued = [];
  for (let d = 0n; d < BigInt(count); d++)
    issued.push(
      await issueAddress(gen, words, SIM_CHAIN_ID, d, d === 0n ? null : d - 1n),
    );
  return issued;
}

/** A pool where the wallet holds `notes` notes among as many leaves of others: half came from deposits to address 0 on
 *  lane 0, half from payments, each payer paying an address of its own. For every ten notes the wallet has also paid
 *  someone once, so a restore follows its change and its sent payments too. */
async function pool(notes, payers) {
  const chain = await SimChain.start();
  const { compliance } = chain;
  const spending = await openAccount(0n);
  const fvk = spending.fullViewingKey;
  const mine = await addressesOf(spending, payers + 1);
  const [other] = await addressesOf(await openAccount(1n), 1);
  for (let i = 0; i < notes; i++) {
    const k = i >> 1;
    const amount = { assetId: SIM_ASSET, value: BigInt(i + 2) };
    const leafIndex = BigInt(chain.leafCount);
    let to = mine[0];
    let output;
    if (i % 2 === 0) {
      ({ output } = await depositOutput(
        fvk,
        0n,
        BigInt(k),
        to,
        compliance,
        amount,
      ));
      await chain.landDeposit(output, DEPOSITOR);
      if (i % 10 !== 4) await chain.foreignDeposit();
    } else {
      to = mine[1 + (k % payers)];
      output = await mintPaymentOutput(
        BigInt(id(`payer ${k}`)) >> 3n,
        compliance,
        to.address,
        amount,
        [BigInt(i), 0n],
      );
      await chain.landTransfer(output, null);
    }
    if (i % 20 !== 0 && i % 20 !== 15) continue;
    const input = {
      note: output.note,
      leaf: output.leaf,
      leafIndex,
      d: to.d,
      nkX: to.address.nkX,
      holder: holderOf(to),
    };
    const nullifier = await ownedNullifier(
      fvk,
      SIM_CHAIN_ID,
      input,
      compliance,
    );
    const payment = await paymentOutputOf(
      fvk,
      nullifier,
      0n,
      other.address,
      compliance,
      { ...amount, value: 1n },
      [0n, 0n],
    );
    const { output: change } = await selfOutputOf(
      fvk,
      nullifier,
      1n,
      input,
      compliance,
      packParents(leafIndex, 0n),
      { ...amount, value: amount.value - 1n },
    );
    const record = await writeSenderRecord(
      fvk,
      {
        kind: "spend",
        firstNullifier: nullifier,
        firstOutputLeaf: payment.leaf,
      },
      { leaf: payment.leaf, payeeViewX: other.address.viewX },
    );
    await chain.landTransfer(payment, { nullifier, record, change });
  }
  return chain;
}

/** `work`'s result, how long it took, and the longest it kept the thread from every other event. */
async function timed(work) {
  const { port1, port2 } = new MessageChannel();
  let last = performance.now();
  let block = 0;
  const mark = () => {
    const now = performance.now();
    block = Math.max(block, now - last);
    last = now;
  };
  port1.onmessage = () => {
    mark();
    port2.postMessage(null);
  };
  port2.postMessage(null);
  const start = performance.now();
  const value = await work();
  const ms = performance.now() - start;
  mark();
  port1.close();
  return { value, ms, block };
}

const median = (values) =>
  [...values].sort((a, b) => a - b)[values.length >> 1];

/** One pool's times, medians of three wallets opened from the phrase, and a digest of all that was read: `first` is a
 *  session's first restore, `next` the one after it with the same keys. */
export async function measure({ notes, payers }) {
  const chain = await pool(notes, payers);
  const logs = await new SimNode(chain).getLogs({
    address: [SIM_POOL, SIM_KEYSTORE],
    fromBlock: SIM_START_BLOCK,
    toBlock: chain.head,
  });
  const range = {
    chainId: SIM_CHAIN_ID,
    pool: SIM_POOL,
    keystore: SIM_KEYSTORE,
    fromBlock: SIM_START_BLOCK,
    keystoreFromBlock: SIM_START_BLOCK,
    toBlock: chain.head,
    keystoreRoot: EMPTY_ROOT,
    maxBlockSpan: chain.head,
  };
  const digests = new Set();
  const runs = [];
  let found;
  for (let i = 0; i < RUNS; i++) {
    const spending = await openAccount(0n);
    const parse = await timed(() =>
      readPoolHistory({ getLogs: () => Promise.resolve(logs) }, range),
    );
    const history = parse.value;
    const tree = await timed(() => noteTreeFromHistory(history));
    const first = await timed(() => restoreAccount(spending, history));
    const next = await timed(() => restoreAccount(spending, history));
    runs.push({ parse, tree, first, next });
    for (const { value } of [first, next])
      digests.add(
        id(
          JSON.stringify(
            [value, history, tree.value.levels, tree.value.getRoot()],
            (_, v) => (typeof v === "bigint" ? `${v}` : v),
          ),
        ),
      );
    found = {
      logs: logs.length,
      leaves: tree.value.nextLeafIndex,
      notes: first.value.notes.filter((n) => n.spentIn === null).length,
      sent: first.value.sent.length,
      addresses: first.value.addresses.length,
    };
  }
  return {
    ...found,
    digests: [...digests],
    times: Object.fromEntries(
      Object.keys(runs[0]).map((part) => [
        part,
        {
          ms: median(runs.map((r) => r[part].ms)),
          block: median(runs.map((r) => r[part].block)),
        },
      ]),
    ),
  };
}

export const run = (query) =>
  measure({
    notes: Number(query.get("notes")),
    payers: Number(query.get("payers")),
  });
