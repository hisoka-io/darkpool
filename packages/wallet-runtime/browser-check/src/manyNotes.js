// A pool in memory where one wallet holds many notes, for the page's own node to read. Runs in Node.
import { id } from "ethers";
import {
  addressGenerationKey,
  incomingViewingKey,
  SeedRoot,
  writeSenderRecord,
} from "@hisoka/wallets/keys";
import { packParents } from "@hisoka/wallets/note";
import { issueAddress } from "@hisoka/wallets/state";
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
  SIM_TOKEN,
  SimChain,
} from "./bigPool.ts";

export const PHRASE =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const DEPOSITOR = "0x00000000000000000000000000000000000000d1";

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
export async function pool(notes, payers) {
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

export const BIG = {
  config: {
    chainId: Number(SIM_CHAIN_ID),
    pool: SIM_POOL,
    keystore: SIM_KEYSTORE,
    startBlock: SIM_START_BLOCK,
  },
  tokens: [{ symbol: "hUSD", address: SIM_TOKEN, decimals: 6 }],
};
