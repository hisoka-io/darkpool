import { Transaction, Wallet, type JsonRpcPayload } from "ethers";
import { describe, expect, it } from "vitest";
import {
  type AccountSigner,
  type ClientProver,
  HowlWallet,
  type PendingAction,
} from "../client/index.js";
import type { RuntimeStore } from "../store/runtimeStore.js";
import type { SubmissionOutcome, SubmitterPort } from "../submit/ports.js";
import { DARK_POOL_INTERFACE } from "../abi.js";
import { SIM_POOL, SimChain, SimNode, simProver } from "./fixtures/simPool.js";
import {
  OTHER_PHRASE,
  PHRASE,
  PURSE,
  SIM_CONFIG,
  SIM_HUSD,
} from "./fixtures/simWallet.js";
import { SeedRoot } from "@hisoka/wallets/keys";

/**
 * Random calls, faults, reloads and reorgs on the pool in memory, by a visitor who believes the wallet and does what it
 * says. After every step no request may have been carried out twice, and in the end what the visitor believes, what the
 * chain holds and what the wallet shows have to be one. SEED=<first> SEEDS=<how many> STEPS=<each> OFF=<faults left out>.
 */
const FIRST = Number(process.env.SEED ?? 1);
const COUNT = Number(process.env.SEEDS ?? 3);
const STEPS = Number(process.env.STEPS ?? 30);
const OFF = new Set((process.env.OFF ?? "").split(","));
const TRACE = process.env.TRACE === "1";

const OTHER_TOKEN = {
  symbol: "hETH",
  address: Wallet.createRandom().address,
  decimals: 18,
};
const TOKENS = [SIM_HUSD, OTHER_TOKEN];

type Rng = () => number;
const seeded = (seed: number): Rng => {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4_294_967_296;
  };
};

type Kind = "shield" | "pay" | "cashOut";
interface Intent {
  readonly id: number;
  readonly kind: Kind;
  readonly token: number;
  readonly amount: bigint;
  readonly to: string;
  tries: number;
  belief: "wanted" | "uncertain" | "done" | "given up";
}
interface Landed {
  readonly raw: string;
  readonly data: string;
  readonly block: number;
  readonly ok: boolean;
}
interface Waiting {
  readonly raw: string;
  readonly from: string;
}

class Violation extends Error {}
class Killed extends Error {}

/** Whether the next proof is made; the world of the moment says so. */
let proverWorks = (_: string): Promise<object> => Promise.resolve({});
const randomProofs = Object.fromEntries(
  (["deposit", "transfer", "split", "join", "withdraw"] as const).map((n) => [
    n,
    async (w: never) => ({
      ...(await proverWorks(n)),
      ...(await (
        simProver[n] as (w: never) => ReturnType<ClientProver["split"]>
      )(w)),
      proof: crypto.getRandomValues(new Uint8Array(32)),
    }),
  ]),
) as unknown as ClientProver;

class World {
  chain!: SimChain;
  readonly nodes: SimNode[] = [];
  readonly landed: Landed[] = [];
  readonly mempool: Waiting[] = [];
  readonly holders: string[] = [];
  nonce = 0;
  reorgs = 0;
  /** Runs at a wallet's n-th request from now on. */
  readonly hooks: { after: number; run: () => Promise<void> }[] = [];
  readonly trace: string[] = [];

  constructor(readonly rng: Rng) {}

  say(line: string): void {
    this.trace.push(`  [${this.chain.head}] ${line}`);
    if (TRACE) console.log(this.trace.at(-1));
  }
  chance(p: number): boolean {
    return this.rng() < p;
  }
  upTo(n: number): number {
    return Math.floor(this.rng() * n);
  }
  pick<T>(from: readonly T[]): T {
    return from[this.upTo(from.length)];
  }

  async start(holders: readonly string[]): Promise<void> {
    this.holders.push(...holders);
    this.chain = await this.#fresh();
  }
  async #fresh(): Promise<SimChain> {
    const chain = await SimChain.start();
    for (const h of this.holders)
      for (const t of TOKENS) chain.mint(t.address, h, PURSE);
    return chain;
  }

  async land(raw: string): Promise<void> {
    const tx = Transaction.from(raw);
    await this.chain.rpc("eth_sendRawTransaction", [raw]);
    const receipt = (await this.chain.rpc("eth_getTransactionReceipt", [
      tx.hash,
    ])) as { status: string };
    this.landed.push({
      raw,
      data: tx.data,
      block: this.chain.head,
      ok: receipt.status === "0x1",
    });
    this.say(
      `lands ${nameOf(tx.data)} ${tx.hash?.slice(0, 8)} ${receipt.status === "0x1" ? "" : "REVERTED"}`,
    );
  }

  /** Lands `n` waiting transactions, each account's in its own order. */
  async release(n: number): Promise<void> {
    for (const w of this.mempool.splice(0, n)) await this.land(w.raw);
  }

  /** The newest `depth` blocks are replaced: what was in them waits again, or is lost. */
  async reorg(depth: number): Promise<void> {
    this.reorgs++;
    const to = Math.max(11, this.chain.head - depth);
    const kept = this.landed.filter((l) => l.block <= to);
    const dropped = this.landed.filter((l) => l.block > to);
    const next = await this.#fresh();
    for (const l of kept) {
      next.mine(l.block - 1 - next.head);
      await next.rpc("eth_sendRawTransaction", [l.raw]);
    }
    next.mine(to - next.head);
    this.landed.splice(0, this.landed.length, ...kept);
    this.chain = next;
    for (const node of this.nodes as { chain: SimChain }[]) node.chain = next;
    const again = dropped.filter(() => this.chance(0.85));
    this.mempool.unshift(
      ...again.map(({ raw }) => ({
        raw,
        from: Transaction.from(raw).from ?? "",
      })),
    );
    this.say(
      `REORG of ${depth}: ${dropped.length} out, ${again.length} of them wait again`,
    );
    if (this.chance(0.5)) await this.release(this.mempool.length);
    next.mine(this.upTo(4));
  }

  times(data: ReadonlySet<string>): number {
    return this.landed.filter((l) => l.ok && data.has(l.data)).length;
  }
}

const nameOf = (data: string): string =>
  DARK_POOL_INTERFACE.parseTransaction({ data })?.name ?? "approve";

/** A node of the world's chain: transactions go to the world, and requests can fail or bring something about. */
class ModelNode extends SimNode {
  away = 0;
  broadcast: (raw: string) => Promise<string>;
  constructor(readonly world: World) {
    super(world.chain);
    world.nodes.push(this);
    this.broadcast = async (raw) => {
      await world.land(raw);
      return Transaction.from(raw).hash ?? "";
    };
  }
  override async _send(payload: JsonRpcPayload | JsonRpcPayload[]) {
    const { world } = this;
    const [p] = [payload].flat();
    for (const h of [...world.hooks])
      if (--h.after <= 0) {
        world.hooks.splice(world.hooks.indexOf(h), 1);
        await h.run();
      }
    if (this.away > 0) {
      this.away--;
      throw new Error("connection lost");
    }
    if (p.method === "eth_getTransactionCount")
      return [{ id: p.id, result: `0x${(++world.nonce).toString(16)}` }];
    if (p.method === "eth_sendRawTransaction")
      return [
        {
          id: p.id,
          result: await this.broadcast((p.params as string[])[0]),
        },
      ];
    return super._send(payload);
  }
}

class Disk {
  readonly rows = new Map<string, string>();
}
/** One session's hold on the disk: a session that ended neither reads nor writes any more. */
class Session implements RuntimeStore {
  dead = false;
  writes = 0;
  killAt: { write: number; applied: boolean } | null = null;
  failAt: number | null = null;
  onDeath: () => void = () => undefined;
  mayDie: () => boolean = () => true;
  constructor(readonly disk: Disk) {}
  get(key: string): Promise<string | null> {
    if (this.dead) return new Promise(() => undefined);
    return Promise.resolve(this.disk.rows.get(key) ?? null);
  }
  set(key: string, value: string): Promise<void> {
    return this.setMany([[key, value]]);
  }
  setMany(
    entries: readonly (readonly [string, string | null])[],
  ): Promise<void> {
    if (this.dead) return new Promise(() => undefined);
    const apply = () => {
      for (const [k, v] of entries)
        if (v === null) this.disk.rows.delete(k);
        else this.disk.rows.set(k, v);
    };
    this.writes++;
    if (this.killAt?.write === this.writes && this.mayDie()) {
      if (this.killAt.applied) apply();
      this.kill();
      return new Promise(() => undefined);
    }
    if (this.failAt === this.writes)
      return Promise.reject(new Error("QuotaExceededError"));
    apply();
    return Promise.resolve();
  }
  kill(): void {
    this.dead = true;
    this.onDeath();
  }
}

class Visitor {
  wallet!: HowlWallet;
  session!: Session;
  readonly disk = new Disk();
  readonly intents: Intent[] = [];
  /** The call data the wallet made for each request, and what friends sent it. */
  readonly dataOf = new Map<number, Set<string>>();
  readonly incoming: { data: string; token: number; amount: bigint }[] = [];
  readonly known = new Set<string>();
  /** The call data behind each transaction hash: a visitor follows the link and sees which request it was. */
  readonly behind = new Map<string, string>();
  running: Intent | null = null;
  /** Two looks at once may both be told. */
  overlapped = false;
  honest = false;
  /** How far the device's clock is from the chain's, in seconds. */
  drift = 0;
  /** The visitor's two public accounts, and the one connected now. */
  readonly keys: readonly string[];
  key: string;
  askedFrom = "";
  wrongAccount = "";
  own!: ModelNode;
  reads!: ModelNode;
  friend!: HowlWallet;
  friendAddresses: string[] = [];
  readonly relayer = Wallet.createRandom();
  readonly relayed: boolean;

  constructor(readonly w: World) {
    this.keys = [1, 2].map(
      (n) =>
        `0x${(BigInt(n) * 0x100000000n + BigInt(w.upTo(1e9))).toString(16).padStart(64, "0")}`,
    );
    this.key = this.keys[0];
    this.relayed = w.chance(0.6);
  }

  async begin(): Promise<void> {
    const { w } = this;
    this.drift = w.pick(OFF.has("drift") ? [0] : [0, 0, 0, -400, 400, -5_000]);
    proverWorks = (n) =>
      !this.honest && !OFF.has("prover") && this.running && w.chance(0.05)
        ? Promise.reject(new Error(`no memory for ${n}`))
        : Promise.resolve({});
    const friendKey = `0x${"77".repeat(32)}`;
    await w.start([
      ...this.keys.map((k) => new Wallet(k).address),
      new Wallet(friendKey).address,
    ]);
    this.friend = await this.#open(
      OTHER_PHRASE,
      new Session(new Disk()),
      friendKey,
      undefined,
    );
    await this.friend.balance();
    for (let i = 0; i < 2; i++)
      this.friendAddresses.push(await this.friend.newAddress());
    for (const t of TOKENS) await this.friend.shield(t.symbol, 500n);
    await this.reload();
    await this.wallet.balance();
  }

  async #open(
    phrase: string,
    store: Session,
    key: string,
    submitter: SubmitterPort | undefined,
    own = new ModelNode(this.w),
    reads = new ModelNode(this.w),
  ): Promise<HowlWallet> {
    return HowlWallet.open({
      config: SIM_CONFIG,
      seed: await SeedRoot.fromMnemonic(phrase),
      prover: randomProofs,
      provider: reads,
      signer: new Wallet(key, own) as unknown as AccountSigner,
      logSpan: 50_000,
      receiptPollMs: 1,
      receiptTimeoutMs: 60,
      log: () => undefined,
      clock: () => Number(this.w.chain.time) + this.drift,
      tokens: TOKENS,
      store,
      ...(submitter === undefined ? {} : { submitter }),
    });
  }

  async reload(): Promise<void> {
    this.session?.kill();
    this.session = new Session(this.disk);
    // The moments between the write that marks a result as told and the page hearing it.
    if (OFF.has("untold"))
      this.session.mayDie = () =>
        !this.intents.some(
          (i) =>
            (i === this.running || i.belief === "uncertain") &&
            this.carriedOut(i) > 0,
        );
    this.own = new ModelNode(this.w);
    this.reads = new ModelNode(this.w);
    this.own.broadcast = (raw) => this.#fromAccount(raw);
    this.wallet = await this.#open(
      PHRASE,
      this.session,
      this.key,
      this.relayed
        ? { sender: "relayer", submit: (call) => this.#fromRelayer(call) }
        : undefined,
      this.own,
      this.reads,
    );
  }

  async #note(data: string): Promise<void> {
    if (this.known.has(data) || this.running === null) return;
    const row = (await this.wallet.client.actions()).find(
      (a) => a.call.data === data,
    );
    if (row === undefined || row.internal) return;
    this.known.add(data);
    const held = this.dataOf.get(this.running.id) ?? new Set();
    held.add(data);
    this.dataOf.set(this.running.id, held);
  }

  async #fromAccount(raw: string): Promise<string> {
    const { w } = this;
    const tx = Transaction.from(raw);
    if (tx.to === SIM_POOL) await this.#note(tx.data);
    if (tx.from !== this.askedFrom)
      this.wrongAccount = `${tx.from} sends for ${this.askedFrom}`;
    this.behind.set(tx.hash ?? "", tx.data);
    const name = nameOf(tx.data);
    const queue = async (now: boolean) => {
      w.mempool.push({ raw, from: tx.from ?? "" });
      if (now) await w.release(w.mempool.length);
    };
    const fate = this.honest ? 0 : w.rng();
    if (fate < 0.7) await queue(true);
    else if (fate < 0.8) {
      w.say(`account declines ${name}`);
      throw Object.assign(new Error("no"), { code: 4001 });
    } else if (fate < 0.9) {
      w.say(`account sends ${name}, it waits`);
      await queue(false);
    } else if (fate < 0.95) {
      const now = w.chance(0.5);
      w.say(`account sends ${name} (${now ? "lands" : "waits"}) and fails`);
      await queue(now);
      throw new Error("socket hang up");
    } else w.say(`account sends ${name}, its node loses it`);
    return tx.hash ?? "";
  }

  async #fromRelayer(call: {
    to: string;
    data: string;
  }): Promise<SubmissionOutcome> {
    const { w } = this;
    await this.#note(call.data);
    const name = nameOf(call.data);
    const raw = await this.relayer.signTransaction({
      to: call.to,
      data: call.data,
      chainId: 31_337n,
      nonce: ++w.nonce,
      gasLimit: 1_000_000n,
      maxFeePerGas: 1n,
      maxPriorityFeePerGas: 1n,
      type: 2,
    });
    const txHash = Transaction.from(raw).hash ?? "";
    this.behind.set(txHash, call.data);
    const lost: SubmissionOutcome = {
      status: "unknown",
      detail: "lost",
      resumeToken: w.chance(0.3) ? txHash : null,
    };
    const fate = this.honest ? 0 : w.rng();
    const lies = !OFF.has("lies");
    // Runs the call first, like every relayer.
    try {
      await w.chain.rpc("eth_call", [
        { from: this.relayer.address, ...call },
        "latest",
      ]);
    } catch (cause) {
      const data = (cause as { data?: string }).data;
      const errorName =
        data === undefined
          ? undefined
          : DARK_POOL_INTERFACE.parseError(data)?.name;
      w.say(`relayer refuses ${name}: ${errorName}`);
      return {
        status: "not-sent",
        stage: "relayer",
        detail: `${errorName}`,
        ...(errorName === undefined ? {} : { errorName }),
      };
    }
    const push = () => w.mempool.push({ raw, from: this.relayer.address });
    if (fate < 0.55) {
      await w.land(raw);
      return { status: "included", txHash, blockNumber: w.chain.head };
    }
    if (fate < 0.63) {
      w.say(`relayer is busy for ${name}`);
      return { status: "not-sent", stage: "relayer", detail: "busy" };
    }
    if (fate < 0.71 && lies) {
      w.say(`relayer says ${name} was not sent, and it waits`);
      push();
      return { status: "not-sent", stage: "relayer", detail: "busy" };
    }
    if (fate < 0.8) {
      w.say(`relayer's answer to ${name} is lost, it landed`);
      await w.land(raw);
      return lost;
    }
    if (fate < 0.9) {
      w.say(`relayer's answer to ${name} is lost, it waits`);
      push();
      return lost;
    }
    if (fate < 0.94) {
      w.say(`relayer names another transaction for ${name}, it waits`);
      push();
      return {
        status: w.chance(0.5) ? "included" : "reverted",
        txHash: `0x${"ab".repeat(32)}`,
        blockNumber: w.chain.head,
        reason: "no",
      };
    }
    w.say(`relayer loses ${name}`);
    return lost;
  }

  carriedOut(i: Intent): number {
    return this.w.times(this.dataOf.get(i.id) ?? new Set());
  }

  holds(token: number): bigint {
    const moved = this.intents
      .filter((i) => i.token === token)
      .reduce(
        (sum, i) =>
          sum +
          BigInt(this.carriedOut(i)) *
            (i.kind === "shield" ? i.amount : -i.amount),
        0n,
      );
    return this.incoming
      .filter((i) => i.token === token)
      .reduce(
        (sum, i) => sum + BigInt(this.w.times(new Set([i.data]))) * i.amount,
        moved,
      );
  }

  check(): void {
    if (this.wrongAccount !== "")
      throw new Violation(`WRONG ACCOUNT: ${this.wrongAccount}`);
    for (const i of this.intents)
      if (this.carriedOut(i) > 1)
        throw new Violation(
          `TWICE: ${show(i)} was carried out ${this.carriedOut(i)} times`,
        );
  }

  #believe(i: Intent, belief: Intent["belief"], why: string): void {
    this.w.say(`visitor: ${show(i)} is ${belief} (${why})`);
    i.belief = belief;
  }

  /** The request news of `kind` is about, as the visitor sees it: the one still open, else the last one asked for. */
  #about(kind: string, txHash: string | null | undefined): Intent | undefined {
    const data = this.behind.get(txHash ?? "");
    const linked = this.intents.find(
      (i) => data !== undefined && this.dataOf.get(i.id)?.has(data),
    );
    if (linked !== undefined) return linked;
    const some = this.intents.filter((i) => i.kind === kind && i.tries > 0);
    return some.filter((i) => i.belief === "uncertain").at(-1) ?? some.at(-1);
  }

  /** Which of its rows a wallet asked now would speak of: a result without a hash names none. */
  async rows(): Promise<{ data: string; action: string }[]> {
    const { client } = this.wallet;
    const open = (await client.actions()).filter((a) => a.state === "open");
    return [...(await client.news()).map((n) => n.action), ...open]
      .filter((a) => !a.internal)
      .map((a) => ({ data: a.call.data, action: a.action }));
  }

  hear(
    p: PendingAction | null,
    reorgs: number,
    rows: readonly { data: string; action: string }[] = [],
  ): void {
    const { w } = this;
    w.say(`pending(): ${p === null ? "null" : `${p.call} ${p.status}`}`);
    if (p === null) {
      for (const i of this.intents)
        if (i.belief === "uncertain")
          this.#believe(i, "wanted", "nothing open");
      return;
    }
    if (p.call === "prepare") return;
    const named = { shield: "deposit", pay: "transfer", cashOut: "withdraw" };
    const row = rows.find((r) => r.action === named[p.call as Kind]);
    const about =
      p.txHash === null && row !== undefined
        ? this.intents.find((i) => this.dataOf.get(i.id)?.has(row.data))
        : this.#about(p.call, p.txHash);
    if (about === undefined)
      throw new Violation(`NEWS OF NOTHING: ${p.call} ${p.status}`);
    if (p.status === "waiting") {
      if (about.belief !== "uncertain")
        this.#believe(about, "uncertain", "waiting");
      return;
    }
    if (p.status === "expired") {
      this.#believe(about, "wanted", "expired");
      return;
    }
    if (
      about.belief === "done" &&
      w.reorgs === 0 &&
      !this.overlapped &&
      !OFF.has("again")
    )
      throw new Violation(`TOLD TWICE that ${show(about)} landed`);
    this.#landed(about, "pending", reorgs);
  }

  #landed(i: Intent, by: string, reorgs: number): void {
    this.#believe(i, "done", by);
    if (this.w.reorgs > 0 && OFF.has("takenback")) return;
    if (this.carriedOut(i) === 0 && this.w.reorgs === reorgs)
      throw new Violation(`TOLD LANDED by ${by}: ${show(i)} did not`);
  }

  async #alive<T>(work: Promise<T>): Promise<T> {
    const { session } = this;
    return Promise.race([
      work,
      new Promise<never>((_, reject) => {
        if (session.dead) reject(new Killed());
        session.onDeath = () => reject(new Killed());
      }),
    ]);
  }

  /** Rows of the running request whose call never reached anyone. */
  async #adopt(i: Intent): Promise<void> {
    for (const { data } of await this.rows())
      if (!this.known.has(data)) {
        this.known.add(data);
        this.dataOf.set(
          i.id,
          (this.dataOf.get(i.id) ?? new Set<string>()).add(data),
        );
      }
  }

  async look(): Promise<PendingAction | null | undefined> {
    const { reorgs } = this.w;
    try {
      const rows = await this.#alive(this.rows());
      const p = await this.#alive(this.wallet.pending());
      this.hear(p, reorgs, rows);
      return p;
    } catch (cause) {
      if (cause instanceof Violation) throw cause;
      if (cause instanceof Killed) {
        this.w.say("reload during pending()");
        await this.reload();
      } else this.w.say(`pending() fails: ${(cause as Error).message}`);
      return undefined;
    }
  }

  async ask(asked: Intent, resend = false): Promise<void> {
    const { w } = this;
    let i = asked;
    if (resend) {
      const [row] = (await this.wallet.client.actions()).filter(
        (a) => a.state === "open",
      );
      i =
        this.intents.find((o) =>
          this.dataOf.get(o.id)?.has(row?.call.data ?? ""),
        ) ?? asked;
    }
    const { reorgs } = w;
    if (!resend) i.tries++;
    this.running = i;
    this.askedFrom = new Wallet(this.key).address;
    w.say(`${resend ? "sendPending for" : `ask ${i.tries} for`} ${show(i)}`);
    const token = TOKENS[i.token].symbol;
    // A page polls beside the call; what it hears it hears.
    let poll: Promise<unknown> = Promise.resolve();
    if (!this.honest && !OFF.has("poll") && w.chance(0.25))
      w.hooks.push({
        after: w.upTo(40),
        run: () => {
          this.overlapped = true;
          poll = this.wallet
            .pending()
            .then((p) => {
              if (p !== null && p.status !== "waiting") this.hear(p, reorgs);
            })
            .catch((e: unknown) => (e instanceof Violation ? e : undefined));
          return Promise.resolve();
        },
      });
    try {
      const call = resend
        ? this.wallet.sendPending()
        : i.kind === "shield"
          ? this.wallet.shield(token, i.amount)
          : i.kind === "pay"
            ? this.wallet.pay(token, i.amount, i.to)
            : this.wallet.cashOut(token, i.amount, i.to);
      const moves = resend && (await this.rows()).length === 0;
      await this.#alive(call);
      // The wallet's own merge went out: nobody was paid by it.
      if (moves) return;
      this.#landed(i, resend ? "sendPending" : "its call", reorgs);
    } catch (cause) {
      if (cause instanceof Violation) throw cause;
      if (cause instanceof Killed) {
        w.say("reload during the call");
        if (i.belief !== "done") i.belief = "uncertain";
        await this.reload();
        await this.#adopt(i);
        await this.look();
        return;
      }
      const {
        code = "none",
        message,
        context,
      } = cause as Error & {
        code?: string;
        context?: Record<string, string>;
      };
      w.say(`answer: ${message.slice(0, 150)}`);
      if (!this.session.dead) await this.#adopt(i);
      if (code === "EARLIER_LANDED") {
        if (message.includes("the transaction sent earlier")) return;
        const about = this.#about(i.kind, context?.txHash) ?? i;
        if (about !== i || resend) {
          if (
            about.belief === "done" &&
            w.reorgs === 0 &&
            !this.overlapped &&
            !OFF.has("again")
          )
            throw new Violation(
              `TOLD THE WRONG CALL: ${show(i)} is answered that ${show(about)} landed, which was told before`,
            );
        }
        if (about.belief !== "done")
          this.#landed(about, "EARLIER_LANDED", reorgs);
        return;
      }
      if (i.belief === "done") return;
      if (code === "ACTION_OPEN") {
        if (i.belief !== "uncertain") i.belief = "wanted";
        await this.look();
        return;
      }
      i.belief = "uncertain";
      if (
        code === "INSUFFICIENT_FUNDS" ||
        code === "ABOVE_LIMIT" ||
        code === "NOTE_SELECTION"
      ) {
        i.belief = "given up";
        return;
      }
      await this.look();
    } finally {
      const heard = await Promise.race([
        poll,
        new Promise((r) => setTimeout(r, 2_000)),
      ]);
      this.running = null;
      w.hooks.length = 0;
      if (heard instanceof Violation) throw heard;
    }
  }

  newIntent(): Intent {
    const { w } = this;
    const token = w.chance(0.75) ? 0 : 1;
    const has = this.holds(token);
    const kind: Kind =
      has < 5n || w.chance(0.4) ? "shield" : w.chance(0.5) ? "pay" : "cashOut";
    const some = BigInt(1 + w.upTo(40));
    const amount =
      kind === "shield"
        ? some
        : w.chance(0.2)
          ? has
          : w.chance(0.15)
            ? 1n
            : some < has
              ? some
              : has;
    const i: Intent = {
      id: this.intents.length,
      kind,
      token,
      amount,
      to:
        kind === "pay"
          ? w.pick(this.friendAddresses)
          : kind === "cashOut"
            ? w.chance(0.5)
              ? this.relayer.address
              : Wallet.createRandom().address
            : "",
      tries: 0,
      belief: "wanted",
    };
    this.intents.push(i);
    return i;
  }

  async receive(): Promise<void> {
    const { w } = this;
    let to: string;
    try {
      to = await this.wallet.newAddress();
    } catch (cause) {
      w.say(`newAddress(): ${(cause as Error).message.slice(0, 60)}`);
      return;
    }
    const token = w.chance(0.75) ? 0 : 1;
    const amount = BigInt(1 + w.upTo(12));
    const from = w.landed.length;
    await this.friend.pay(TOKENS[token].symbol, amount, to).catch(() => null);
    const sent = w.landed
      .slice(from)
      .filter((l) => nameOf(l.data) === "privateTransfer");
    const last = sent.at(-1);
    if (last !== undefined)
      this.incoming.push({ data: last.data, token, amount });
    w.say(`a friend pays ${amount} of ${TOKENS[token].symbol}`);
  }

  async connect(key: string | null): Promise<void> {
    this.w.say(key === null ? "disconnects" : "connects an account");
    await this.wallet.connect(
      key === null
        ? null
        : (new Wallet(key, this.own) as unknown as AccountSigner),
    );
    if (key !== null) this.key = key;
  }

  /** Something that comes between two requests of the running call. */
  arm(): void {
    const { w } = this;
    if (!OFF.has("account") && w.chance(0.06))
      w.hooks.push({
        after: 4 + w.upTo(60),
        run: () => this.connect(w.pick([null, ...this.keys])),
      });
    if (!OFF.has("reload") && w.chance(0.12))
      this.session.killAt = {
        write: this.session.writes + 1 + w.upTo(12),
        applied: w.chance(0.5),
      };
    if (!OFF.has("quota") && w.chance(0.05))
      this.session.failAt = this.session.writes + 1 + w.upTo(12);
    if (!OFF.has("reorg") && w.chance(0.08))
      w.hooks.push({
        after: w.upTo(60),
        run: () => w.reorg(1 + w.upTo(w.chance(0.7) ? 4 : 64)),
      });
    if (w.chance(0.15))
      w.hooks.push({ after: w.upTo(60), run: () => w.release(9) });
    if (w.chance(0.1))
      w.hooks.push({
        after: w.upTo(60),
        run: () => {
          const node = w.chance(0.7) ? this.reads : this.own;
          node.away = 1 + w.upTo(6);
          w.say(`a node is away for ${node.away} requests`);
          return Promise.resolve();
        },
      });
  }

  async step(): Promise<void> {
    const { w } = this;
    if (this.session.dead) await this.reload();
    const dice = w.rng();
    if (dice < 0.1) await w.release(1 + w.upTo(3));
    else if (dice < 0.16) w.chain.mine(1 + w.upTo(w.chance(0.4) ? 190 : 5));
    else if (dice < 0.2 && !OFF.has("reorg"))
      await w.reorg(1 + w.upTo(w.chance(0.6) ? 3 : 64));
    else if (dice < 0.24) await this.reload();
    else if (dice < 0.34) await this.receive();
    else {
      this.arm();
      const open = this.intents.find((i) => i.belief === "uncertain");
      const again = this.intents.find(
        (i) => i.belief === "wanted" && i.tries > 0,
      );
      if (open !== undefined && w.chance(0.75))
        if (w.chance(0.75)) {
          await this.look();
          w.chain.mine(w.upTo(60));
        } else await this.ask(open, true);
      else if (again !== undefined && w.chance(0.85)) await this.ask(again);
      else await this.ask(this.newIntent());
      if (!this.session.dead) this.session.killAt = this.session.failAt = null;
      w.hooks.length = 0;
      this.own.away = this.reads.away = 0;
      if (this.wallet.account === null) await this.connect(this.key);
    }
    this.check();
  }

  async finish(): Promise<void> {
    const { w } = this;
    this.honest = true;
    w.say("everything lands that can; two hours pass");
    await w.release(w.mempool.length);
    w.chain.mine(600);
    await this.reload();
    for (let i = 0; i < 12; i++)
      if ((await this.look()) === null && i > 0) break;
    for (const i of this.intents) {
      const done = i.belief === "done";
      const times = this.carriedOut(i);
      // A result taken back by a reorg, whose news another call of its kind dropped.
      if (done && times === 0 && w.reorgs > 0 && OFF.has("takenback")) continue;
      if (done !== (times === 1) && i.tries > 0)
        throw new Violation(
          `WRONG BELIEF: ${show(i)} is ${i.belief}, carried out ${times} times`,
        );
    }
    const shown = await this.wallet.balance();
    TOKENS.forEach((t, n) => {
      if (shown.tokens[n].total !== this.holds(n))
        throw new Violation(
          `BALANCE of ${t.symbol}: shows ${shown.tokens[n].total}, has ${this.holds(n)}`,
        );
    });
    const restored = await (
      await this.#open(PHRASE, new Session(new Disk()), this.key, undefined)
    ).balance();
    TOKENS.forEach((t, n) => {
      if (restored.tokens[n].total !== this.holds(n))
        throw new Violation(
          `RESTORE of ${t.symbol}: finds ${restored.tokens[n].total}, has ${this.holds(n)}`,
        );
    });
    for (let n = 0; n < 2; n++) {
      const works = async (kind: Kind, amount: bigint, to: string) => {
        const i: Intent = {
          id: this.intents.length,
          kind,
          token: n,
          amount,
          to,
          tries: 0,
          belief: "wanted",
        };
        this.intents.push(i);
        for (let k = 0; k < 6 && i.belief !== "done"; k++) await this.ask(i);
        if (i.belief !== "done")
          throw new Violation(`LOCKED: ${show(i)} fails`);
      };
      await works("shield", 3n, "");
      await works("cashOut", this.holds(n), Wallet.createRandom().address);
      this.check();
    }
  }
}

/** A step takes seconds; one that takes minutes waits for something that never comes. */
const inTime = (work: Promise<void>, what: string): Promise<void> =>
  Promise.race([
    work,
    new Promise<never>((_, reject) =>
      setTimeout(
        () => reject(new Violation(`HANGS: ${what} does not end`)),
        180_000,
      ).unref(),
    ),
  ]);

const show = (i: Intent): string =>
  `#${i.id} ${i.kind} ${i.amount} ${TOKENS[i.token].symbol}`;

describe("random calls, faults, reloads and reorgs", () => {
  it(`carries out every request once and tells the truth, seeds ${FIRST} to ${FIRST + COUNT - 1}`, async () => {
    const failures: string[] = [];
    let steps = 0;
    for (let seed = FIRST; seed < FIRST + COUNT; seed++) {
      const world = new World(seeded(seed));
      const visitor = new Visitor(world);
      try {
        await visitor.begin();
        for (let i = 0; i < STEPS; i++, steps++)
          await inTime(visitor.step(), "a step");
        await inTime(visitor.finish(), "the end");
      } catch (cause) {
        const what =
          cause instanceof Violation
            ? cause.message
            : `CRASH: ${(cause as Error).stack ?? ""}`;
        failures.push(`seed ${seed}: ${what}`);
        console.log(
          `seed ${seed} (${visitor.relayed ? "relayer" : "own account"}, clock ${visitor.drift}): ${what}\n${world.trace.slice(-Number(process.env.LINES ?? 28)).join("\n")}`,
        );
      }
    }
    console.log(
      `${steps} steps, ${COUNT} wallets, ${failures.length} failures\n${failures.join("\n")}`,
    );
    expect(failures).toEqual([]);
  }, 3_600_000);
});
