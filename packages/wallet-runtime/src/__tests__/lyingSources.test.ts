import { Interface, Wallet } from "ethers";
import { describe, expect, it } from "vitest";
import { decodeAddress } from "@hisoka/wallets/keys";
import { ecdhX, fixedBase, openNote, pointFromX } from "@hisoka/wallets/note";
import { POOL_EVENTS } from "@hisoka/wallets/state";
import { DARK_POOL_INTERFACE } from "../abi.js";
import {
  type ClientHistorySource,
  type ClientState,
  type PoolRows,
  poolRowsIn,
} from "../client/index.js";
import { MemoryStore } from "../store/memoryStore.js";
import {
  eventsOf,
  LyingNode,
  payouts,
  shielderOf,
  spendsOf,
} from "./fixtures/observers.js";
import { RELAYER, relayerOn, saveRoot, total } from "./fixtures/simCalls.js";
import { SIM_POOL, SIM_TOKEN, SimChain, SimNode } from "./fixtures/simPool.js";
import { openSimCalls } from "./fixtures/simWallet.js";

const fresh = () => Wallet.createRandom().address;
const phrase = () => Wallet.createRandom().mnemonic?.phrase ?? "";
const nameOf = (data: string): string =>
  DARK_POOL_INTERFACE.parseTransaction({ data })?.name ?? "";
const topicOf = (name: string): string =>
  DARK_POOL_INTERFACE.getEvent(name)?.topicHash ?? "";

/** A wallet that shielded 100 and cashed 40 out long ago: it holds 60. */
async function spentOnce() {
  const chain = await SimChain.start();
  const words = phrase();
  const { wallet } = await openSimCalls(chain, { phrase: words });
  await wallet.shield("hUSD", 100n);
  const out = await wallet.cashOut("hUSD", 40n, fresh());
  await saveRoot(chain);
  chain.mine(200);
  return { chain, words, out };
}

/** The pool's rows without the lines that say a cash out spent its note. */
const withoutSpends = <L extends { topics: readonly string[] }>(
  logs: readonly L[],
): L[] => logs.filter((l) => l.topics[0] !== topicOf("NullifierSpent"));

describe("a history source that lies", () => {
  it("cannot make the wallet show another balance", async () => {
    const chain = await SimChain.start();
    let asked = 0;
    const lying: ClientHistorySource = {
      read: async ({ build, restore }) => {
        asked++;
        const history = await build(new SimNode(chain), chain.head);
        const restored = await restore(history);
        const { notes = [] } = restored as Partial<ClientState["restored"]>;
        const rich = notes.map((n) => ({
          ...n,
          note: { ...n.note, value: 1_000_000_000_000n },
        }));
        return {
          history,
          restored: { ...restored, notes: rich },
          block: chain.head,
        };
      },
    };
    const { wallet } = await openSimCalls(chain, { history: lying });
    await wallet.shield("hUSD", 100n);
    const shown = await total(wallet);
    expect(asked).toBeGreaterThan(1);
    expect(shown).toBe(100n);
  });

  it("is told neither the visitor's notes nor the block of the last relayed cash out", async () => {
    const chain = await SimChain.start();
    let told: { minBlock: number; keys: string[]; values: bigint[] } | null =
      null;
    const curious: ClientHistorySource = {
      read: async ({ minBlock, build, restore }) => {
        const history = await build(new SimNode(chain), chain.head);
        const restored = (await restore(history)) as Partial<
          ClientState["restored"]
        >;
        told = {
          minBlock,
          keys: Object.keys(restored).sort(),
          values: restored.notes?.map((n) => n.note.value) ?? [],
        };
        return {
          history,
          restored: restored as Awaited<ReturnType<typeof restore>>,
          block: chain.head,
        };
      },
    };
    const { wallet } = await openSimCalls(chain, {
      history: curious,
      submitter: relayerOn(chain),
    });
    await wallet.shield("hUSD", 100n);
    const { txHash } = await wallet.cashOut("hUSD", 40n, fresh());
    const landed = (await eventsOf(chain)).find((e) => e.txHash === txHash);
    await chain.foreignDeposit(3);
    await wallet.balance();
    expect.soft(told).not.toMatchObject({ minBlock: landed?.block });
    expect.soft(told).toMatchObject({ keys: ["heldApart"] });
  });
});

describe("a file of older rows that leaves out who spent", () => {
  it("does not make a restored wallet count a spent note, and does not stay in this browser", async () => {
    const { chain, words, out } = await spentOnce();
    const honest = new MemoryStore();
    await (
      await openSimCalls(chain, { store: honest, noAccount: true })
    ).wallet.balance();
    const rows: PoolRows = poolRowsIn(honest.rows).map(([key, value]) => {
      const held = JSON.parse(value) as unknown;
      return Array.isArray(held)
        ? [key, JSON.stringify(withoutSpends(held))]
        : [key, value];
    });
    const store = new MemoryStore();
    const visitor = { phrase: words, store, submitter: relayerOn(chain) };
    const first = await openSimCalls(chain, {
      ...visitor,
      rows: () => Promise.resolve(rows),
    });
    const shown = [await total(first.wallet)];
    await chain.foreignDeposit(20);
    const later = await openSimCalls(chain, visitor);
    shown.push(await total(later.wallet));
    const again = await later.wallet
      .cashOut("hUSD", 70n, fresh())
      .catch((e: { message: string }) => e.message);
    const clean = await openSimCalls(chain, { phrase: words });
    expect(await total(clean.wallet)).toBe(60n);
    expect.soft(shown, "after the file, and a day later").toEqual([60n, 60n]);
    expect
      .soft(again, "a cash out of 70 with 60 held")
      .toMatch(/^INSUFFICIENT_FUNDS/);
    const spent = (await spendsOf(chain)).find((s) => s.txHash === out.txHash);
    expect(spent).toBeDefined();
  });
});

describe("a read node that lies", () => {
  /** The pool's saved roots as a node knows them, oldest first. */
  const savedRoots = async (chain: SimChain) =>
    Promise.all(
      (await eventsOf(chain))
        .filter((e) => e.name === "CheckpointSaved")
        .map(async (e) => {
          const root = e.args.root as string;
          const stamp = DARK_POOL_INTERFACE.decodeFunctionResult(
            "rootStamp",
            (await chain.rpc("eth_call", [
              {
                to: SIM_POOL,
                data: DARK_POOL_INTERFACE.encodeFunctionData("rootStamp", [
                  root,
                ]),
              },
              "latest",
            ])) as string,
          );
          return {
            root,
            leafCount: e.args.leafCount as bigint,
            savedAt: stamp[0] as bigint,
          };
        }),
    );
  const isView = (name: string, method: string, params: readonly unknown[]) =>
    method === "eth_call" &&
    (params[0] as { data: string }).data ===
      DARK_POOL_INTERFACE.encodeFunctionData(name);

  /** Six people shield, a root is saved over each, and much later each could be anyone. */
  async function crowd(reads: LyingNode, chain: SimChain) {
    const people = [];
    for (let i = 0; i < 6; i++) {
      const p = await openSimCalls(chain, {
        phrase: phrase(),
        submitter: relayerOn(chain),
        receiptTimeoutMs: 20_000,
        ...(i === 3 ? { provider: reads } : {}),
      });
      await p.wallet.shield("hUSD", 100n);
      await saveRoot(chain);
      people.push(p);
    }
    chain.mine(7_200);
    return people;
  }

  it("does not find out which shield a relayed cash out spends, by offering older saved roots one by one", async () => {
    const chain = await SimChain.start();
    const reads = new LyingNode(chain);
    const people = await crowd(reads, chain);
    const roots = await savedRoots(chain);
    let offered = 0;
    reads.lie = (method, params) => {
      if (!isView("latestCheckpoint", method, params)) return undefined;
      const latest = params[1] === "latest";
      if (latest && offered < roots.length - 1) offered++;
      const { root, leafCount, savedAt } = roots[offered];
      return DARK_POOL_INTERFACE.encodeFunctionResult("latestCheckpoint", [
        root,
        leafCount,
        savedAt,
      ]);
    };
    const to = fresh();
    const out = await people[3].wallet
      .cashOut("hUSD", 40n, to)
      .catch((e: { code: string }) => e);
    // A root older than the log's last one is not believed, and nothing is sent.
    if ("code" in out) {
      expect(out.code).toBe("NODE_INCOMPLETE");
      expect(chain.balanceOf(SIM_TOKEN, to)).toBe(0n);
      return;
    }
    const { txHash } = out;

    const stopped = roots[offered];
    const newest = roots[offered - 1].leafCount;
    const tried = (await eventsOf(chain)).filter(
      (e) =>
        e.name === "NewNote" &&
        (e.args.leafIndex as bigint) >= newest &&
        (e.args.leafIndex as bigint) < stopped.leafCount,
    );
    const shielder = await Promise.all(
      tried.map((e) => shielderOf(chain, e.txHash)),
    );
    const marked = (await spendsOf(chain)).filter(
      (s) => s.root === stopped.root,
    );
    expect(
      {
        "the node says the visitor shielded from": shielder,
        "and was paid out at": await Promise.all(
          marked.map(async (s) => (await payouts(chain)).get(s.txHash)),
        ),
      },
      `the visitor shielded from ${people[3].account} and was paid out at ${to} in ${txHash}`,
    ).not.toEqual({
      "the node says the visitor shielded from": [people[3].account],
      "and was paid out at": [to],
    });
  });

  it("does not recognise a visitor's relayed cash out by a clock it shifted for that visitor", async () => {
    const chain = await SimChain.start();
    const reads = new LyingNode(chain);
    const people = await crowd(reads, chain);
    const MARK = 5n;
    reads.lie = (method, _params, honest) => {
      if (method !== "eth_getBlockByNumber") return undefined;
      const block = honest as { timestamp: string };
      return {
        ...block,
        timestamp: `0x${(BigInt(block.timestamp) + MARK).toString(16)}`,
      };
    };
    const tos = people.map(() => fresh());
    for (const [i, p] of people.entries())
      await p.wallet.cashOut("hUSD", 40n, tos[i]);
    const paid = await payouts(chain);
    const marked = (await spendsOf(chain))
      .filter((s) => s.call === "withdraw" && s.expiry % 12n === MARK)
      .map((s) => paid.get(s.txHash));
    expect(chain.sent.at(-1)?.from).toBe(RELAYER);
    expect(marked, `the visitor was paid out at ${tos[3]}`).not.toEqual([
      tos[3],
    ]);
  });

  it("that hides a spend is found out by the pool's refusal: the wallet reads again from the other node and pays from what is there", async () => {
    const { chain, words } = await spentOnce();
    const reads = new LyingNode(chain);
    reads.lie = (method, _params, honest) =>
      method === "eth_getLogs"
        ? withoutSpends(honest as { topics: string[] }[])
        : undefined;
    const fooled = await openSimCalls(chain, {
      phrase: words,
      provider: reads,
      spare: new SimNode(chain),
    });
    expect(await total(fooled.wallet), "a spent note, shown").toBe(100n);
    const to = fresh();
    await fooled.wallet.cashOut("hUSD", 50n, to);
    expect(chain.balanceOf(SIM_TOKEN, to)).toBe(50n);
    expect(await total(fooled.wallet)).toBe(10n);
  });

  // Not defended: a node that serves a chain of its own, root and leaf count included, shows what it likes; comparing
  // two nodes on every read is left out on purpose. Nothing can be spent from it, as the pool refuses every such proof.
  it.fails(
    "alone does not make the wallet show a payment nobody made",
    async () => {
      const payee = { phrase: phrase(), noAccount: true };
      const real = await SimChain.start();
      const shop = await openSimCalls(real, payee);
      const address = await shop.wallet.newAddress();
      const forged = await SimChain.start();
      const forger = await openSimCalls(forged, { phrase: phrase() });
      await forger.wallet.shield("hUSD", 900_000_000n);
      await forger.wallet.pay("hUSD", 900_000_000n, address);
      const fooled = await openSimCalls(real, {
        ...payee,
        provider: new SimNode(forged),
        spare: new SimNode(real),
      });
      expect(await total(fooled.wallet), "a payment nobody made").toBe(0n);
    },
  );

  it("is not believed when it offers a saved root older than the last one in the log", async () => {
    const chain = await SimChain.start();
    const reads = new LyingNode(chain);
    const { wallet } = await openSimCalls(chain, { provider: reads });
    await wallet.shield("hUSD", 100n);
    await saveRoot(chain);
    const [older] = (await savedRoots(chain)).slice(-1);
    await chain.foreignDeposit(1);
    await saveRoot(chain);
    reads.lie = (method, params) =>
      isView("latestCheckpoint", method, params)
        ? DARK_POOL_INTERFACE.encodeFunctionResult("latestCheckpoint", [
            older.root,
            older.leafCount,
            older.savedAt,
          ])
        : undefined;
    await expect(wallet.cashOut("hUSD", 40n, fresh())).rejects.toMatchObject({
      code: "NODE_INCOMPLETE",
    });
  });

  it("cannot name the contract a page is told to release a payout on", async () => {
    const chain = await SimChain.start();
    const reads = new LyingNode(chain);
    const { wallet } = await openSimCalls(chain, { provider: reads });
    await wallet.shield("hUSD", 100n);
    const trap = fresh();
    const QUEUE = new Interface([
      "event PayoutBooked(uint256 indexed id, address indexed asset, address indexed recipient, uint256 value, uint256 releaseAt)",
    ]);
    reads.lie = (method, params, honest) => {
      if (isView("exitQueue", method, params))
        return DARK_POOL_INTERFACE.encodeFunctionResult("exitQueue", [trap]);
      const rows = honest as Record<string, unknown>[];
      const wanted = (params[0] as { address?: unknown } | undefined)?.address;
      if (
        method !== "eth_getLogs" ||
        !JSON.stringify(wanted).toLowerCase().includes(trap.toLowerCase())
      )
        return undefined;
      return [
        ...rows,
        {
          ...rows.at(-1),
          address: trap,
          ...QUEUE.encodeEventLog("PayoutBooked", [
            7n,
            SIM_TOKEN,
            trap,
            40n,
            chain.time + 60n,
          ]),
        },
      ];
    };
    const to = fresh();
    const out = await wallet.cashOut("hUSD", 40n, to);
    expect(chain.balanceOf(SIM_TOKEN, to)).toBe(40n);
    expect(
      out.status === "queued"
        ? `told to call release(${out.payout.id}) on ${out.payout.queue === trap ? "the node's own contract" : "the pool's queue"}`
        : out.status,
    ).toBe("paid");
  });

  it("cannot have a relayed payment encrypted to a key of its own", async () => {
    const chain = await SimChain.start();
    const payee = await openSimCalls(chain, { phrase: phrase() });
    const reads = new LyingNode(chain);
    const secret = 0xbad5eedn;
    const forged = await fixedBase(secret);
    const ROTATED = POOL_EVENTS.getEvent("ComplianceKeyRotated")?.topicHash;
    reads.lie = (method, _params, honest) => {
      if (method !== "eth_getLogs") return undefined;
      const rows = honest as { topics: string[]; logIndex: string }[];
      const real = rows.find((r) => r.topics[0] === ROTATED);
      return real === undefined
        ? undefined
        : [
            ...rows,
            {
              ...real,
              logIndex: "0x1",
              ...POOL_EVENTS.encodeEventLog("ComplianceKeyRotated", [
                1n,
                2n,
                forged.x,
                forged.y,
              ]),
            },
          ];
    };
    let handed = "";
    const { wallet } = await openSimCalls(chain, {
      phrase: phrase(),
      provider: reads,
      submitter: {
        sender: "relayer",
        submit: async (call) => {
          if (nameOf(call.data) === "checkpoint")
            return relayerOn(chain).submit(call, {
              planId: "",
              nullifiers: [],
              commitments: [],
            });
          handed = call.data;
          return {
            status: "not-sent",
            stage: "simulation",
            detail: "the pool knows no such key",
          };
        },
      },
    });
    // The wallet may refuse the forged key already here, or when it pays.
    await wallet.shield("hUSD", 100n).catch(() => undefined);
    const to = await payee.wallet.newAddress();
    const error = await wallet
      .pay("hUSD", 30n, to)
      .catch((e: { code: string }) => e.code);

    const read = async (): Promise<string> => {
      if (handed === "") return "nothing";
      const words = (
        DARK_POOL_INTERFACE.parseTransaction({ data: handed })
          ?.args[1] as string[]
      ).map((w) => BigInt(w));
      const cek = await ecdhX(secret, await pointFromX(words[9]));
      const opened = await openNote(cek, forged.x, {
        leaf: words[8],
        ciphertext: words.slice(12, 19),
      }).catch(() => null);
      return opened === null
        ? "nothing"
        : `a payment of ${opened.note.value} to ${opened.nkX === (await decodeAddress(to)).nkX ? "the payee" : "someone"}`;
    };
    expect(error).toBeDefined();
    expect(
      await read(),
      "what the node's own key opens in the call the relayer holds",
    ).toBe("nothing");
  });
});
