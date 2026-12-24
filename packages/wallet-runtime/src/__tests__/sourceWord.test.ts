import { Wallet } from "ethers";
import { describe, expect, it } from "vitest";
import {
  decodeAddress,
  encodeAddress,
  type PaymentAddress,
} from "@hisoka/wallets/keys";
import { DARK_POOL_INTERFACE } from "../abi.js";
import type { ClientHistorySource } from "../client/index.js";
import { MemoryStore } from "../store/memoryStore.js";
import { eventsOf } from "./fixtures/observers.js";
import { relayerOn, saveRoot, total } from "./fixtures/simCalls.js";
import { SIM_TOKEN, SimChain, SimNode } from "./fixtures/simPool.js";
import { openSimCalls } from "./fixtures/simWallet.js";

const phrase = () => Wallet.createRandom().mnemonic?.phrase ?? "";
const fresh = () => Wallet.createRandom().address;
const topicOf = (name: string): string =>
  DARK_POOL_INTERFACE.getEvent(name)?.topicHash ?? "";
const flipped = (hex: string): string =>
  hex.slice(0, -1) + (hex.endsWith("0") ? "1" : "0");
const paidTo = (chain: SimChain, to: string) => chain.balanceOf(SIM_TOKEN, to);

type Row = Awaited<ReturnType<SimNode["getLogs"]>>[number];
const otherTopic = (row: Row, at: number): Row =>
  ({
    ...row,
    topics: row.topics.map((t, i) => (i === at ? flipped(t) : t)),
  }) as unknown as Row;
const otherSpend = (row: Row): Row =>
  row.topics[0] === topicOf("NullifierSpent") ? otherTopic(row, 1) : row;
const otherLeaf = (row: Row): Row =>
  [topicOf("NewNote"), topicOf("NewPrivateMemo")].includes(row.topics[0])
    ? otherTopic(row, 2)
    : row;
const otherTag = (row: Row): Row =>
  row.topics[0] === topicOf("NewPrivateMemo") ? otherTopic(row, 3) : row;

/** A history source whose node was given other rows than the chain's, from block `since` on. */
function fed(
  chain: SimChain,
  change: (row: Row) => Row = (row) => row,
): { source: ClientHistorySource; since: (block: number) => void } {
  const node = new SimNode(chain);
  let from = 0;
  return {
    since: (block) => {
      from = block;
    },
    source: {
      read: async ({ build, restore }) => {
        const block = chain.head;
        const history = await build(
          {
            getLogs: async (f) =>
              (await node.getLogs(f)).map((row) =>
                row.blockNumber < from ? row : change(row),
              ),
          },
          block,
        );
        const restored = await restore(history);
        // As Raven's client: a row that has its words and does not open is the node's fault.
        if (restored.heldApart.length > 0)
          throw new Error("a row found for this wallet does not open");
        return { history, restored, block };
      },
    },
  };
}

/** A cash out of 40 from two notes of 100 that lands after the wallet stopped waiting for it. */
async function lateCashOut(change: (row: Row) => Row) {
  const chain = await SimChain.start();
  const { source, since } = fed(chain, change);
  const { wallet } = await openSimCalls(chain, { history: source });
  await wallet.shield("hUSD", 100n);
  await wallet.shield("hUSD", 100n);
  await saveRoot(chain);
  since(chain.head + 1);
  const to = fresh();
  chain.holdTransactions = true;
  await expect(wallet.cashOut("hUSD", 40n, to)).rejects.toMatchObject({
    code: "UNCONFIRMED",
  });
  chain.holdTransactions = false;
  await chain.release();
  chain.time += 2_200n;
  chain.mine(1);
  expect(paidTo(chain, to)).toBe(40n);
  return { chain, wallet, to };
}

/** A wallet that shielded 100 and cashed 40 out to `to` some blocks ago, opened again on a new device over a source
 *  that hides the spend. */
async function hiddenSpend(blocks: number, relayed: boolean) {
  const chain = await SimChain.start();
  const [words, to] = [phrase(), fresh()];
  const first = await openSimCalls(chain, { phrase: words });
  await first.wallet.shield("hUSD", 100n);
  const { txHash } = await first.wallet.cashOut("hUSD", 40n, to);
  await saveRoot(chain);
  chain.mine(blocks);
  const { wallet } = await openSimCalls(chain, {
    phrase: words,
    history: fed(chain, otherSpend).source,
    ...(relayed ? { submitter: relayerOn(chain) } : {}),
  });
  expect(await total(wallet), "a spent note, shown").toBe(100n);
  return { chain, wallet, to, txHash };
}

describe("a history source with other public words than the chain's", () => {
  it("does not make a payment that landed look expired, so its repeat is refused", async () => {
    const { chain, wallet, to } = await lateCashOut((row) =>
      otherLeaf(otherSpend(row)),
    );
    await wallet.shield("hUSD", 50n);
    await expect(wallet.cashOut("hUSD", 40n, to)).rejects.toMatchObject({
      code: "EARLIER_LANDED",
    });
    expect(paidTo(chain, to)).toBe(40n);
    expect(await total(wallet)).toBe(210n);
  });

  it("does not make a second payment look made by the first", async () => {
    const { chain, wallet, to } = await lateCashOut(otherSpend);
    const first = await wallet.pending();
    expect(first?.status).toBe("landed");
    const second = await wallet.cashOut("hUSD", 40n, to);
    expect(second.txHash).not.toBe(first?.txHash);
    expect(paidTo(chain, to)).toBe(80n);
    const { servedBy, servedReason } = await wallet.balance();
    expect([servedBy, servedReason]).toEqual([
      "logs",
      "it did not show that a note is spent",
    ]);
  });

  it("does not have the note of a payment that just landed picked again", async () => {
    const chain = await SimChain.start();
    const { wallet } = await openSimCalls(chain, {
      history: fed(chain, otherSpend).source,
    });
    await wallet.shield("hUSD", 100n);
    await wallet.shield("hUSD", 100n);
    const to = fresh();
    await wallet.cashOut("hUSD", 40n, to);
    await wallet.cashOut("hUSD", 40n, to);
    expect(paidTo(chain, to)).toBe(80n);
  });

  it.each([true, false])(
    "does not pass an earlier session's payment off as a new one (relayed: %s)",
    async (relayed: boolean) => {
      const { chain, wallet, to, txHash } = await hiddenSpend(70, relayed);
      await expect(wallet.cashOut("hUSD", 40n, to)).rejects.toMatchObject({
        code: "EARLIER_LANDED",
        context: { txHash },
      });
      expect(paidTo(chain, to)).toBe(40n);
      await wallet.cashOut("hUSD", 40n, to);
      expect(paidTo(chain, to)).toBe(80n);
      expect(await total(wallet)).toBe(20n);
    },
  );

  it.each([true, false])(
    "that hides an older spend holds up no payment (relayed: %s)",
    async (relayed: boolean) => {
      const { chain, wallet } = await hiddenSpend(200, relayed);
      const to = fresh();
      await wallet.cashOut("hUSD", 50n, to);
      expect(paidTo(chain, to)).toBe(50n);
      expect(await total(wallet)).toBe(10n);
      expect(await wallet.pending()).toBeNull();
    },
  );

  it("does not have a deposit lane or an address used twice by a wallet opened from its phrase", async () => {
    const chain = await SimChain.start();
    const words = phrase();
    const first = await openSimCalls(chain, { phrase: words });
    await first.wallet.shield("hUSD", 100n);
    const given = await first.wallet.newAddress();
    const payer = await openSimCalls(chain, { phrase: phrase() });
    await payer.wallet.shield("hUSD", 100n);
    await payer.wallet.pay("hUSD", 30n, given);

    const otherEphemeral = (row: Row): Row =>
      row.topics[0] === topicOf("NewNote")
        ? ({
            ...row,
            data: `${flipped(row.data.slice(0, 66))}${row.data.slice(66)}`,
          } as unknown as Row)
        : otherTag(row);
    const { wallet } = await openSimCalls(chain, {
      phrase: words,
      history: fed(chain, otherEphemeral).source,
    });
    expect(await wallet.newAddress()).not.toBe(given);
    await wallet.shield("hUSD", 50n);
    const ephemerals = (await eventsOf(chain))
      .filter((e) => e.name === "NewNote")
      .map((e) => e.args.ephemeralPK_x as bigint);
    expect(new Set(ephemerals).size).toBe(ephemerals.length);
  });
});

describe("a payment sealed to keys that are not the payee's", () => {
  it("costs the payee one read of plain logs, also across sessions, and no more", async () => {
    const chain = await SimChain.start();
    const words = phrase();
    const store = new MemoryStore();
    const payee = { phrase: words, history: fed(chain).source, store };
    const { wallet } = await openSimCalls(chain, payee);
    const payer = await openSimCalls(chain, { phrase: phrase() });
    const mine: PaymentAddress = await decodeAddress(await wallet.newAddress());
    const { nkX } = await decodeAddress(await payer.wallet.newAddress());
    await payer.wallet.shield("hUSD", 100n);
    await payer.wallet.pay("hUSD", 30n, await encodeAddress({ ...mine, nkX }));
    const reads = [await wallet.balance(), await wallet.balance()];
    const later = await openSimCalls(chain, payee);
    reads.push(await later.wallet.balance());
    expect(reads.map((r) => [r.servedBy, r.tokens[0].total])).toEqual([
      ["logs", 0n],
      ["raven", 0n],
      ["raven", 0n],
    ]);

    await payer.wallet.pay("hUSD", 30n, await encodeAddress(mine));
    const paid = await later.wallet.balance();
    expect([paid.servedBy, paid.tokens[0].total]).toEqual(["raven", 30n]);
  });
});
