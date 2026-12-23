import { inspect } from "node:util";
import { Interface, Wallet } from "ethers";
import { describe, expect, it } from "vitest";
import { decodeAddress, encodeAddress } from "@hisoka/wallets/keys";
import { PARENTS_HIDDEN } from "@hisoka/wallets/note";
import { openBrowserWallet } from "../client/browser.js";
import { MemoryStore } from "../store/memoryStore.js";
import type { SubmitterPort } from "../submit/ports.js";
import type { ClientHistorySource } from "../client/index.js";
import {
  cashOutsNamedBy,
  connectionsBehind,
  eventsOf,
  firstLogBlock,
  originsOf,
  paymentsNamedBy,
  payouts,
  shielderOf,
  spendsOf,
} from "./fixtures/observers.js";
import { RELAYER, relayerOn, saveRoot } from "./fixtures/simCalls.js";
import { SIM_FINALITY, SimChain, SimNode } from "./fixtures/simPool.js";
import { openSimCalls, SIM_HUSD } from "./fixtures/simWallet.js";

const fresh = () => Wallet.createRandom().address;
const phrase = () => Wallet.createRandom().mnemonic?.phrase ?? "";

/** A visitor whose payments and cash outs go through a relayer. */
const visitor = (
  chain: SimChain,
  options: Parameters<typeof openSimCalls>[1] = {},
) =>
  openSimCalls(chain, {
    phrase: phrase(),
    submitter: relayerOn(chain),
    ...options,
  });

/** An honest private source: it serves the pool's rows over a connection of its own. */
const privateSource = (chain: SimChain): ClientHistorySource => ({
  read: async ({ build, restore }) => {
    const node = new SimNode(chain);
    const history = await build(node, chain.head);
    return { history, restored: await restore(history), block: chain.head };
  },
});

describe("what everyone learns from the chain, with a relayer in use", () => {
  // Not defended: a spend that needs a root saved for its note names that root on chain, and in a quiet pool the root
  // covers that note alone. A busy pool, or a wait for others' notes, hides it; the page says so.
  it.fails(
    "in a quiet pool, a cash out right after a shield does not name the account that shielded",
    async () => {
      const chain = await SimChain.start();
      const others = await visitor(chain);
      await others.wallet.shield("hUSD", 70n);
      await chain.foreignDeposit(5);
      await saveRoot(chain);
      const { wallet, account } = await visitor(chain);
      await wallet.shield("hUSD", 100n);
      const to = fresh();
      const out = await wallet.cashOut("hUSD", 40n, to);

      const spend = (await spendsOf(chain)).find(
        (s) => s.txHash === out.txHash,
      );
      if (spend === undefined) throw new Error("the cash out did not land");
      const origins = (await originsOf(chain, spend)) ?? [];
      const named = await Promise.all(
        origins.map((o) => shielderOf(chain, o.txHash)),
      );
      expect((await payouts(chain)).get(out.txHash)).toBe(to);
      expect(chain.sent.at(-1)?.from).toBe(RELAYER);
      expect(named, `who shielded what ${to} received`).not.toEqual([account]);
    },
  );

  it.fails(
    "in a quiet pool, shield, pay and cash out: the payment and the payout address do not lead back to the shielding account",
    async () => {
      const chain = await SimChain.start();
      const payee = await visitor(chain);
      const hers = await payee.wallet.newAddress();
      await chain.foreignDeposit(5);
      await saveRoot(chain);
      const { wallet, account } = await visitor(chain);
      await wallet.shield("hUSD", 100n);
      const paid = await wallet.pay("hUSD", 30n, hers);
      const to = fresh();
      const out = await wallet.cashOut("hUSD", 20n, to);

      const spends = await spendsOf(chain);
      const back = async (txHash: string): Promise<string[]> => {
        const spend = spends.find((s) => s.txHash === txHash);
        const origins =
          spend === undefined ? null : await originsOf(chain, spend);
        return (origins ?? []).map((o) => o.txHash);
      };
      const chainOfThree = {
        "cash out comes from": await back(out.txHash),
        "payment comes from": await Promise.all(
          (await back(paid.txHash)).map((t) => shielderOf(chain, t)),
        ),
      };
      expect(chainOfThree).not.toEqual({
        "cash out comes from": [paid.txHash],
        "payment comes from": [account],
      });
    },
  );

  it("(control) a note that waited under a root others share names nobody", async () => {
    const chain = await SimChain.start();
    const { wallet } = await visitor(chain);
    await wallet.shield("hUSD", 100n);
    await chain.foreignDeposit(40);
    await saveRoot(chain);
    const out = await wallet.cashOut("hUSD", 40n, fresh());
    const spend = (await spendsOf(chain)).find((s) => s.txHash === out.txHash);
    if (spend === undefined) throw new Error("the cash out did not land");
    const origins = (await originsOf(chain, spend)) ?? [];
    expect(origins.length).not.toBe(1);
  });

  it("notes gathered before two cash outs do not tie the two payout addresses to one wallet", async () => {
    const chain = await SimChain.start();
    const payer = await visitor(chain);
    await payer.wallet.shield("hUSD", 1_000n);
    const { wallet } = await visitor(chain);
    const tos = [fresh(), fresh()];
    const tags: bigint[][] = [];
    for (const to of tos) {
      for (const amount of [50n, 60n])
        await payer.wallet.pay("hUSD", amount, await wallet.newAddress());
      const since = chain.head;
      await wallet.cashOut("hUSD", 110n, to);
      tags.push(
        (await eventsOf(chain))
          .filter((e) => e.name === "NewPrivateMemo" && e.block > since)
          .map((e) => e.args.tag as bigint),
      );
    }
    expect(tags.map((t) => t.length)).toEqual([2, 2]);
    const shared = tags[0].filter((t) => tags[1].includes(t));
    expect(
      shared.length,
      "tags seen before both cash outs, readable by anyone",
    ).toBe(0);
  });
});

describe("what a read node learns, with a relayer in use", () => {
  for (const [how, history] of [
    ["reading plain logs", undefined],
    ["with a private history source serving", privateSource],
  ] as const)
    it(`${how}: it cannot say which cash out belongs to the visitor`, async () => {
      const chain = await SimChain.start();
      const { wallet, reads } = await visitor(
        chain,
        history === undefined ? {} : { history: history(chain) },
      );
      await wallet.shield("hUSD", 100n);
      const other = await visitor(chain);
      await other.wallet.shield("hUSD", 500n);
      reads.seen.length = 0;
      await other.wallet.cashOut("hUSD", 10n, fresh());
      const mine = fresh();
      await wallet.cashOut("hUSD", 40n, mine);
      await other.wallet.cashOut("hUSD", 11n, fresh());
      if (history !== undefined)
        expect((await wallet.balance()).servedBy).toBe("raven");
      expect((await payouts(chain)).size).toBe(3);
      expect(
        await cashOutsNamedBy(reads.seen, chain),
        `the visitor's payout is ${mine}`,
      ).not.toContain(mine);
    });

  it("it cannot say which payment the visitor made", async () => {
    const chain = await SimChain.start();
    const payee = await visitor(chain);
    const other = await visitor(chain);
    await other.wallet.shield("hUSD", 500n);
    const { wallet, reads } = await visitor(chain, {
      receiptTimeoutMs: 20_000,
      submitter: {
        sender: "relayer",
        submit: async (call) => {
          chain.holdTransactions = true;
          const txHash = await chain.submit(RELAYER, call.to, call.data);
          return { status: "unknown", detail: "sent", resumeToken: txHash };
        },
      } satisfies SubmitterPort,
    });
    await wallet.shield("hUSD", 100n);
    await saveRoot(chain);
    const to = [
      await payee.wallet.newAddress(),
      await payee.wallet.newAddress(),
      await payee.wallet.newAddress(),
    ];
    await other.wallet.pay("hUSD", 1n, to[0]);
    await saveRoot(chain);
    reads.seen.length = 0;
    const paying = wallet.pay("hUSD", 30n, to[1]);
    while (chain.pending.length === 0)
      await new Promise((ok) => setTimeout(ok, 1));
    await chain.foreignDeposit(2);
    await new Promise((ok) => setTimeout(ok, 100));
    await chain.release();
    chain.holdTransactions = false;
    const ticking = setInterval(() => chain.mine(), 2);
    const { txHash } = await paying.finally(() => clearInterval(ticking));
    await other.wallet.pay("hUSD", 2n, to[2]);
    const payments = (await eventsOf(chain)).filter(
      (e) => e.name === "NewPrivateMemo",
    );
    expect(payments).toHaveLength(3);
    expect(
      await paymentsNamedBy(reads.seen, chain),
      `the visitor's payment is ${txHash}`,
    ).not.toEqual([txHash]);
  });

  it("the expiry in a relayed call does not lead to the connection that built it", async () => {
    const chain = await SimChain.start();
    const visitors = [];
    for (const who of ["first", "second", "third"]) {
      const v = await visitor(chain);
      await v.wallet.shield("hUSD", 100n);
      visitors.push({ who, ...v });
    }
    await chain.foreignDeposit(16);
    const built = new Map<string, string>();
    for (const { who, wallet } of visitors) {
      built.set((await wallet.cashOut("hUSD", 10n, fresh())).txHash, who);
      await chain.foreignDeposit(1);
    }
    const connections = new Map(visitors.map((v) => [v.who, v.reads.seen]));
    const guessed = new Map<string, string>();
    for (const spend of await spendsOf(chain)) {
      const behind = await connectionsBehind(connections, chain, spend);
      if (behind.length === 1) guessed.set(spend.txHash, behind[0]);
    }
    const right = [...guessed].filter(([tx, who]) => built.get(tx) === who);
    // One in three can match by chance.
    expect(
      right.length,
      "spends tied to the connection behind, of 3",
    ).toBeLessThan(2);
  });

  it("the limits it is asked for are the same before a shield, a payment and a cash out", async () => {
    const chain = await SimChain.start();
    const { wallet, reads } = await visitor(chain, {
      tokens: [
        SIM_HUSD,
        {
          symbol: "hETH",
          address: Wallet.createRandom().address,
          decimals: 18,
        },
      ],
    });
    const LIMITS = new Interface([
      "function ruleOf(address)",
      "function outflowRemaining(address)",
    ]);
    const to = await wallet.newAddress();
    const asked: string[] = [];
    for (const call of [
      () => wallet.shield("hUSD", 100n),
      () => wallet.pay("hUSD", 1n, to),
      () => wallet.cashOut("hUSD", 1n, fresh()),
    ]) {
      reads.seen.length = 0;
      await call();
      const limits = reads.seen.flatMap(({ method, params }) => {
        const { data } = (params[0] ?? {}) as { data?: string };
        const read =
          method === "eth_call" && data !== undefined
            ? LIMITS.parseTransaction({ data })
            : null;
        return read === null ? [] : [`${read.name} ${String(read.args[0])}`];
      });
      asked.push([...new Set(limits)].sort().join());
    }
    expect(asked[0].split(",")).toHaveLength(4);
    expect(new Set(asked).size).toBe(1);
  });

  it("a returning browser is not recognised on another connection", async () => {
    const chain = await SimChain.start();
    await chain.foreignDeposit(80);
    const kept = [];
    for (const who of ["first", "second", "third"]) {
      const browser = {
        phrase: phrase(),
        store: new MemoryStore(),
        noAccount: true,
      };
      const { wallet, reads } = await visitor(chain, browser);
      await wallet.balance();
      expect(reads.count("eth_getLogs")).toBe(1);
      kept.push({ who, browser, through: chain.head - SIM_FINALITY });
      chain.mine(40);
    }
    chain.mine(7_000);
    const recognised = [];
    for (const { who, browser } of [...kept].reverse()) {
      const { wallet, reads } = await visitor(chain, browser);
      await wallet.balance();
      const from = firstLogBlock(reads.seen);
      const known = kept.filter((k) => k.through === from - 1);
      if (known.length === 1 && known[0].who === who) recognised.push(who);
    }
    expect(recognised, "sessions tied to an earlier one, of 3").toEqual([]);
  });
});

describe("what the wallet's own words and addresses give away", () => {
  it("a phrase put into the wrong field does not come back in the error", async () => {
    const chain = await SimChain.start();
    const { wallet } = await visitor(chain);
    const typed = phrase();
    const came: string[] = [];
    for (const [field, call] of [
      ["cashOut address", () => wallet.cashOut("hUSD", 1n, typed)],
      ["shield token", () => wallet.shield(typed, 1n)],
      ["pay address", () => wallet.pay("hUSD", 1n, typed)],
    ] as const) {
      const error = await call().then(
        () => "",
        (e: { code: string; message: string; context: unknown }) =>
          `${e.code} ${e.message} ${JSON.stringify(e.context)}`,
      );
      expect(error).toMatch(/^BAD_INPUT/);
      if (error.includes(typed)) came.push(field);
    }
    expect(came, "fields whose error repeats the phrase").toEqual([]);
  });

  it("(control) a misspelled phrase comes back in no part of the error", async () => {
    const typed = [...phrase().split(" ").slice(0, 11), "sekrit"].join(" ");
    const error = await openBrowserWallet({
      phrase: typed,
    } as Parameters<typeof openBrowserWallet>[0]).catch((e: unknown) => e);
    const said = inspect(error, { depth: null, showHidden: true });
    expect(said).toContain("BAD_INPUT");
    for (const word of ["sekrit", typed.split(" ").slice(0, 3).join(" ")])
      expect(said).not.toContain(word);
  });

  it("(control) two addresses of one wallet share only the chain and the pool, and a payee does not learn the payer's note", async () => {
    const chain = await SimChain.start();
    const payee = await visitor(chain);
    const [one, two] = [
      await decodeAddress(await payee.wallet.newAddress()),
      await decodeAddress(await payee.wallet.newAddress()),
    ];
    const same = (Object.keys(one) as (keyof typeof one)[]).filter(
      (k) => inspect(one[k]) === inspect(two[k]),
    );
    expect(same.sort()).toEqual([
      "chainId",
      "expiry",
      "handle",
      "ignoredItems",
      "pool",
    ]);
    const { wallet } = await visitor(chain);
    await chain.foreignDeposit(3);
    await wallet.shield("hUSD", 100n);
    await wallet.pay("hUSD", 30n, await encodeAddress(one));
    const [got] = (await payee.wallet.client.sync()).restored.notes;
    expect(got.note.value).toBe(30n);
    expect(got.note.parents).toBe(PARENTS_HIDDEN);
  });

  // Not defended: an account checks a transaction with its own node before it asks its owner, as MetaMask does too, so
  // that node sees the call whatever the answer. The page says so beside "send it from my account".
  it.fails(
    "a declined resend has not shown the account's own node the relayed cash out",
    async () => {
      const chain = await SimChain.start();
      let handed = "";
      const { wallet, own, account } = await visitor(chain, {
        submitter: {
          sender: "relayer",
          submit: (call) => {
            handed = call.data;
            return Promise.resolve({
              status: "unknown",
              detail: "away",
              resumeToken: null,
            });
          },
        },
      });
      await wallet.shield("hUSD", 100n);
      await saveRoot(chain);
      const to = fresh();
      await expect(wallet.cashOut("hUSD", 40n, to)).rejects.toMatchObject({
        code: "UNCONFIRMED",
      });
      own.seen.length = 0;
      own.fault = {
        refuse: (method) =>
          method === "eth_sendRawTransaction"
            ? Object.assign(new Error("no"), { code: 4001 })
            : null,
      };
      await expect(wallet.sendPending()).rejects.toMatchObject({
        code: "DECLINED",
      });
      const shown = own.seen.some(
        ({ params }) =>
          JSON.stringify(params).includes(handed.slice(10, 400)) &&
          JSON.stringify(params).toLowerCase().includes(account.toLowerCase()),
      );
      expect(shown, "account and cash out in one request").toBe(false);
    },
  );
});
