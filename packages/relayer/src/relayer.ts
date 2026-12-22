import { existsSync } from "node:fs";
import { join } from "node:path";
import {
  DARK_POOL_INTERFACE,
  DirectSubmitter,
  type JsonRpc,
  type PoolCall,
} from "@hisoka/wallet-runtime";
import {
  getAddress,
  Interface,
  isAddress,
  Transaction,
  type Wallet,
} from "ethers";
import { readCall, type RelayedCall } from "./call.js";
import {
  type DripConfig,
  type RelayerConfig,
  SEPOLIA_CHAIN_ID,
} from "./config.js";
import { Refusal } from "./refusal.js";
import { isRevert } from "./rpc.js";
import type { Sent, Store } from "./store.js";

const HOUR = 3_600_000;
const DAY = 24 * HOUR;
/** Calls simulated and signed at once; a caller past them is told to come back. */
const MAX_IN_HAND = 48;
/** A transaction offers, and is booked at, this many times the present base fee, so it lands through a climb. */
const PRICE_ROOM = 10n;
/** No honest call needs more; a payee contract could otherwise burn the day's gas money in one withdraw. */
const MOST_CALL_GAS = 3_000_000n;
/**
 * Added to the wallet's own margin. A checkpoint that comes due between the estimate and the block costs up to 66,000 more
 * than that margin at Sepolia's present prices for storage.
 */
const SPARE_GAS = 100_000n;
/** A first shield and its approval, at twice the base fee, with room for a climb: what the ETH half of a gift covers. */
const GIFT_GAS = 8_000_000n;
/** After a checkpoint that reverted, the next one waits this long. */
const UPKEEP_REST_MS = 10 * 60_000;
const LEAST_TIP_WEI = 10_000_000n;
const MOST_TIP_WEI = 100_000_000n;
/** The wallet's proofs hold for 30 minutes; one that ends this soon could pass the simulation and revert in its block. */
const LEAST_LIFE_S = 120n;
/** A note whose transaction reverted gets one more. */
const MOST_TRIES = 2;
/** A block can still be dropped for another; its transactions are looked up once more after this long. */
const SURE_MS = 120_000;
/** A transaction with no receipt leaves the record this long after its nonce went to another. */
const PASSED_MS = 10 * 60_000;
/** And after this long whatever became of it, so one that no server takes cannot hold up the ones behind it. */
const GIVE_UP_MS = HOUR;
const RECEIPT_POLL_MS = 3_000;
const RECEIPT_TIMEOUT_MS = 180_000;
/** Refusals, and other proofs of a landed note, kept for a caller whose answer was lost. */
const ANSWERS_KEPT = 1_000;

function keep<T>(answers: Map<string, T>, key: string, answer: T): void {
  answers.set(key, answer);
  if (answers.size > ANSWERS_KEPT) answers.delete(answers.keys().next().value!);
}

/** What `eth_getCode` answers for an account without code, or one that lends itself a contract's (EIP-7702). */
const PLAIN_ACCOUNT = /^0x($|ef0100)/i;

const TOKEN = new Interface([
  "function balanceOf(address) view returns (uint256)",
  "function transfer(address,uint256) returns (bool)",
]);

/** Whom one half of a gift pays: ETH goes to the address itself, the token by a call to its contract. */
const giftedTo = (tx: Transaction): string =>
  tx.data === "0x"
    ? tx.to!
    : (TOKEN.decodeFunctionData("transfer", tx.data)[0] as string);

type OutgoingCall = PoolCall & { readonly value?: bigint };

export type Log = (event: Readonly<Record<string, string | number>>) => void;

export interface RelayerDeps {
  readonly config: RelayerConfig;
  readonly wallet: Wallet;
  readonly store: Store;
  readonly rpc: JsonRpc;
  readonly broadcast: (raw: string) => Promise<void>;
  readonly now: () => number;
  readonly log: Log;
}

export interface RelayerInfo {
  readonly chainId: number;
  readonly pool: string;
  readonly relayer: string;
  /** Why nothing is being landed now, or `null`. */
  readonly paused: string | null;
  readonly limits: {
    readonly maxGasPriceWei: string;
    readonly maxWeiPerDay: string;
    readonly maxSpendsPerHour: number;
  };
  readonly drip: {
    readonly token: string;
    readonly tokenAmount: string;
    readonly wei: string;
    readonly left: number;
  } | null;
}

export type CallStatus =
  | { readonly state: "unknown" }
  | { readonly state: "pending"; readonly txHash: string | null }
  | {
      readonly state: "included" | "reverted";
      readonly txHash: string;
      readonly blockNumber: number;
    }
  | {
      readonly state: "refused";
      readonly error: string;
      readonly detail: string;
    };

export class Relayer {
  readonly address: string;
  /** Calls being simulated and signed, by call hash and by each nullifier: a second one waits for the first. */
  readonly #inHand = new Map<
    string,
    { readonly landing: Promise<string>; readonly notes: string }
  >();
  readonly #refusals = new Map<string, Refusal>();
  /** Another proof for a note already sent, to the transaction that carries the note. */
  readonly #others = new Map<string, string>();
  /** Addresses whose test money is being signed. */
  readonly #giving = new Set<string>();
  #calls = 0;
  /** Signing runs one at a time, so no two transactions share a nonce. */
  #signing: Promise<unknown> = Promise.resolve();
  #nextNonce = 0;
  #upkeep = false;

  constructor(private readonly deps: RelayerDeps) {
    this.address = deps.wallet.address;
    for (const nonce of this.#nonces())
      this.#nextNonce = Math.max(this.#nextNonce, nonce + 1);
  }

  /** The nonces of this key's transactions on their way; an older key's may still be on record. */
  #nonces(): Set<number> {
    return new Set(
      this.deps.store
        .pending()
        .filter(
          ({ raw }) =>
            raw !== null && Transaction.from(raw).from === this.address,
        )
        .map((s) => s.nonce),
    );
  }

  /** Who lands the spends, and within which limits. */
  async info(): Promise<RelayerInfo> {
    const { config } = this.deps;
    const { drip } = config;
    return {
      chainId: Number(SEPOLIA_CHAIN_ID),
      pool: config.pool,
      relayer: this.address,
      paused: await this.#paused(),
      limits: {
        maxGasPriceWei: config.maxGasPriceWei.toString(),
        maxWeiPerDay: config.maxWeiPerDay.toString(),
        maxSpendsPerHour: config.maxSpendsPerHour,
      },
      drip:
        drip === null
          ? null
          : {
              token: drip.token,
              tokenAmount: drip.tokenAmount.toString(),
              wei: (await this.#giftWei(drip)).toString(),
              left: await this.#dripsLeft(),
            },
    };
  }

  /** Lands a call and returns its transaction hash as soon as it is sent; the same note again returns the same hash. */
  async submit(body: unknown): Promise<string> {
    let call: RelayedCall;
    try {
      call = readCall(body, this.deps.config.pool, this.address);
    } catch (cause) {
      this.deps.log({ event: "submit", result: (cause as Refusal).error });
      throw cause;
    }
    const keys = [call.hash, ...call.nullifiers];
    const notes = call.nullifiers.join();
    for (const key of keys) {
      const running = this.#inHand.get(key);
      if (running === undefined) continue;
      if (running.notes === notes) return running.landing;
      throw new Refusal(
        "note-on-its-way",
        "another transaction that spends one of these notes is on its way",
      );
    }
    const before = this.#sentBefore(call);
    if (before !== null) {
      this.deps.log({ event: "submit", result: "repeat" });
      return before;
    }
    const landing = this.#land(call);
    for (const key of keys) this.#inHand.set(key, { landing, notes });
    try {
      const txHash = await landing;
      this.#refusals.delete(call.hash);
      return txHash;
    } catch (cause) {
      const refusal =
        cause instanceof Refusal
          ? cause
          : new Refusal(
              "trouble",
              "the relayer could not reach the chain",
              503,
            );
      keep(this.#refusals, call.hash, refusal);
      this.deps.log({ event: "submit", result: refusal.error });
      throw refusal;
    } finally {
      for (const key of keys) this.#inHand.delete(key);
    }
  }

  /** The transaction that already carries this call, or another proof for the very same notes. */
  #sentBefore({ hash, nullifiers }: RelayedCall): string | null {
    if (nullifiers.length === 0) return null;
    const { store } = this.deps;
    const same = store.find(hash);
    if (same !== undefined && same.state !== "reverted") return same.txHash;
    const by = nullifiers.map((nullifier) => {
      const sent = store.find(nullifier);
      return sent?.state === "reverted" ? undefined : sent;
    });
    const [first] = by;
    if (first !== undefined && by.every((s) => s?.txHash === first.txHash)) {
      keep(this.#others, hash, first.txHash);
      return first.txHash;
    }
    if (by.some((s) => s?.state === "pending"))
      throw new Refusal(
        "note-on-its-way",
        "another transaction that spends one of these notes is on its way",
      );
    return null;
  }

  async status(hash: string): Promise<CallStatus> {
    const { store } = this.deps;
    const sent =
      store.find(hash) ??
      store.find(this.#others.get(hash.toLowerCase()) ?? "");
    if (sent !== undefined) {
      if (sent.state === "pending") await this.#settle(sent);
      if (sent.state === "gone") return { state: "unknown" };
      return sent.state === "pending"
        ? { state: "pending", txHash: sent.txHash }
        : {
            state: sent.state,
            txHash: sent.txHash,
            blockNumber: sent.blockNumber ?? 0,
          };
    }
    const key = hash.toLowerCase();
    if (this.#inHand.has(key)) return { state: "pending", txHash: null };
    const refusal = this.#refusals.get(key);
    return refusal === undefined
      ? { state: "unknown" }
      : { state: "refused", error: refusal.error, detail: refusal.detail };
  }

  /** Test money, once per address: the token, ETH, or both, whichever the address lacks. */
  async drip(body: unknown): Promise<string[]> {
    const { drip } = this.deps.config;
    const { store, now, log } = this.deps;
    const refuse = (error: string, detail: string, status = 409): never => {
      log({ event: "drip", result: error });
      throw new Refusal(error, detail, status);
    };
    const { address: given } = (body ?? {}) as { address?: unknown };
    if (typeof given !== "string" || !isAddress(given))
      return refuse("bad-address", "address is not an address", 422);
    if (drip === null)
      return refuse("no-drip", "this relayer gives no test money", 404);
    const to = getAddress(given);
    if (store.hadDrip(to) || this.#giving.has(to))
      return refuse("already-given", "this address had its test money");
    const paused = await this.#paused();
    if (paused !== null) return refuse("paused", paused, 503);
    if (store.dripsSince(now() - DAY) >= drip.perDay)
      return refuse("used-up-today", "today's test money is given", 429);
    if ((await this.#dripsLeft()) < 1)
      return refuse("used-up", "the test money is given", 429);
    const [wei, units, gift] = await Promise.all([
      this.#balance(to),
      this.#tokens(to),
      this.#giftWei(drip),
    ]);
    const calls: OutgoingCall[] = [];
    if (units === 0n)
      calls.push({
        to: drip.token,
        data: TOKEN.encodeFunctionData("transfer", [to, drip.tokenAmount]),
      });
    if (wei < gift) calls.push({ to, data: "0x", value: gift });
    if (calls.length === 0)
      return refuse("holds-money", "the address already holds test money");
    if (store.hadDrip(to) || this.#giving.has(to))
      return refuse("already-given", "this address had its test money");
    if (store.dripsSince(now() - DAY) + this.#giving.size >= drip.perDay)
      return refuse("used-up-today", "today's test money is given", 429);
    this.#giving.add(to);
    const hashes = await this.#sendGift(calls, to).finally(() =>
      this.#giving.delete(to),
    );
    log({ event: "drip", result: "given" });
    return hashes;
  }

  /** The chain says what each half costs: a first payment to a new address is dearer than the 21,000 of old. */
  async #sendGift(calls: readonly OutgoingCall[], to: string) {
    const priced = await Promise.all(
      calls.map(async (call) => {
        const least = await this.#quantity("eth_estimateGas", [
          {
            from: this.address,
            to: call.to,
            data: call.data,
            value: `0x${(call.value ?? 0n).toString(16)}`,
          },
        ]);
        return { ...call, gas: (least * 5n) / 4n };
      }),
    );
    return this.#send(priced, "drip", [], 1, to);
  }

  async #giftWei({ wei, maxWei }: DripConfig): Promise<bigint> {
    const wanted = GIFT_GAS * (await this.#baseFee());
    return wanted < wei ? wei : wanted > maxWei ? maxWei : wanted;
  }

  /** Saves a checkpoint when leaves wait for one, and follows up what was sent. Runs on a timer. */
  async tend(): Promise<void> {
    if (this.#upkeep) return;
    this.#upkeep = true;
    try {
      const { store, now } = this.deps;
      if (store.failing) store.save();
      for (const sent of store.pending()) {
        await this.#settle(sent);
        if (sent.state === "pending" && now() - sent.at > 30_000 && sent.raw)
          await this.deps.broadcast(sent.raw).catch(() => undefined);
      }
      for (const sent of store.fresh())
        if (now() - (sent.landedAt ?? 0) > SURE_MS) await this.#confirm(sent);
      await this.#dropStuck();
      const saving = store.pending().some((s) => s.kind === "upkeep");
      if (saving || (await this.#paused()) !== null) return;
      const last = store.latest("upkeep");
      if (last?.state === "reverted" && now() - last.at < UPKEEP_REST_MS)
        return;
      if (!(await this.#leavesWait())) return;
      const { pool } = this.deps.config;
      const data = DARK_POOL_INTERFACE.encodeFunctionData("checkpoint");
      await this.submit({ to: pool, data });
      this.deps.log({ event: "checkpoint", result: "sent" });
    } finally {
      this.#upkeep = false;
    }
  }

  async #land(call: RelayedCall): Promise<string> {
    if (this.#calls >= MAX_IN_HAND)
      throw new Refusal("busy", "too many calls at once; try again", 503);
    this.#calls++;
    try {
      return await this.#landNow(call);
    } finally {
      this.#calls--;
    }
  }

  async #landNow(call: RelayedCall): Promise<string> {
    const { store, now, log } = this.deps;
    const paused = await this.#paused();
    if (paused !== null) throw new Refusal("paused", paused, 503);
    if (call.nullifiers.length === 0) {
      const saving = store.pending().find((s) => s.kind === "upkeep");
      if (saving !== undefined) return saving.txHash;
      if (!(await this.#leavesWait())) {
        // The caller asked just after a checkpoint landed: that one is its answer.
        const saved = store.latest("upkeep");
        if (saved?.state === "included") return saved.txHash;
        throw new Refusal("nothing-waits", "every leaf is under a saved root");
      }
    }
    const tries =
      1 + Math.max(...call.nullifiers.map((n) => this.#reverts(n)), 0);
    if (tries > MOST_TRIES)
      throw new Refusal(
        "reverted-twice",
        "two transactions for this note reverted; its owner can still send it",
      );
    if (
      call.expiry !== 0n &&
      call.expiry < BigInt(Math.floor(now() / 1000)) + LEAST_LIFE_S
    )
      throw new Refusal(
        "ends-too-soon",
        `the proof must hold for ${LEAST_LIFE_S} seconds more`,
      );
    if (call.payee !== null) {
      const code = await this.deps.rpc("eth_getCode", [call.payee, "latest"]);
      if (!PLAIN_ACCOUNT.test(String(code)))
        throw new Refusal(
          "payee-is-a-contract",
          "this relayer pays plain accounts",
        );
    }
    const kind = call.nullifiers.length === 0 ? "upkeep" : "spend";
    const hash = await this.#simulateAndSend(
      call,
      kind,
      [call.hash, ...call.nullifiers],
      tries,
    );
    log({
      event: "submit",
      result: "sent",
      hour: store.spendsSince(now() - HOUR),
    });
    return hash;
  }

  #reverts(nullifier: string): number {
    const sent = this.deps.store.find(nullifier);
    return sent?.state === "reverted" ? (sent.tries ?? 1) : 0;
  }

  /** The wallet's own submitter simulates, sets the gas and sends; its hash comes back at once, its outcome later. */
  #simulateAndSend(
    call: PoolCall,
    kind: Sent["kind"],
    keys: readonly string[],
    tries: number,
  ): Promise<string> {
    // The submitter reports a revert it cannot name and a server's silence alike; the caller must tell them apart.
    let refused = false;
    const rpc: JsonRpc = (method, params) =>
      this.deps.rpc(method, params).catch((cause: unknown) => {
        refused ||= isRevert(cause);
        throw cause;
      });
    return new Promise((resolve, reject) => {
      const submitter = new DirectSubmitter({
        rpc,
        from: this.address,
        sender: "relayer",
        pollIntervalMs: RECEIPT_POLL_MS,
        receiptTimeoutMs: RECEIPT_TIMEOUT_MS,
        sendTransaction: async (ready) => {
          try {
            const gas = ready.gas! + SPARE_GAS;
            if (gas > MOST_CALL_GAS)
              throw new Refusal(
                "too-much-gas",
                `a call may use ${MOST_CALL_GAS} gas`,
              );
            const [hash] = (await this.#send(
              [{ ...ready, gas }],
              kind,
              keys,
              tries,
            )) as [string];
            resolve(hash);
            return hash;
          } catch (cause) {
            reject(cause);
            throw cause;
          }
        },
      });
      submitter
        .submit(call, { planId: kind, nullifiers: [], commitments: [] })
        .then(async (outcome) => {
          if (outcome.status === "not-sent")
            reject(
              outcome.errorName !== undefined
                ? new Refusal(outcome.errorName, "the pool refuses this call")
                : refused
                  ? new Refusal("refused-by-pool", "the pool refuses this call")
                  : new Refusal(
                      "trouble",
                      "the relayer could not reach the chain",
                      503,
                    ),
            );
        })
        .catch(reject);
    });
  }

  /**
   * Signs the calls with the next nonces, records them all, then sends them out in order. When every server refuses the
   * first in clear words, nothing was sent; after that each stays on record and is sent again on the timer.
   */
  #send(
    calls: readonly OutgoingCall[],
    kind: Sent["kind"],
    keys: readonly string[],
    tries = 1,
    gift?: string,
  ): Promise<string[]> {
    const turn = this.#signing.then(async () => {
      const { config, wallet, store, now } = this.deps;
      const [count, base, tip] = await Promise.all([
        this.#quantity("eth_getTransactionCount", [this.address, "pending"]),
        this.#baseFee(),
        this.#tip(),
      ]);
      const roomy = base * PRICE_ROOM + tip;
      const price =
        roomy < config.maxGasPriceWei ? roomy : config.maxGasPriceWei;
      const gas = calls.reduce((sum, call) => sum + (call.gas ?? 0n), 0n);
      if (store.weiSince(now() - DAY) + gas * price > config.maxWeiPerDay)
        throw new Refusal("paused", "today's gas money is used", 503);
      if (
        kind === "spend" &&
        store.spendsSince(now() - HOUR) >= config.maxSpendsPerHour
      )
        throw new Refusal("paused", "this hour's spends are used", 503);
      const taken = this.#nonces();
      let next = Math.max(Number(count), this.#nextNonce);
      const signed: Sent[] = [];
      for (const call of calls) {
        if (call.gas === undefined)
          throw new Error("the call has no gas limit");
        while (taken.has(next)) next++;
        const nonce = next++;
        const tx = Transaction.from(
          await wallet.signTransaction({
            chainId: SEPOLIA_CHAIN_ID,
            type: 2,
            nonce,
            to: call.to,
            data: call.data,
            value: call.value ?? 0n,
            gasLimit: call.gas,
            maxFeePerGas: price,
            maxPriorityFeePerGas: tip < price ? tip : price,
          }),
        );
        signed.push({
          txHash: tx.hash!,
          raw: tx.serialized,
          nonce,
          at: now(),
          wei: (call.gas * price).toString(),
          kind,
          state: "pending",
          blockNumber: null,
          tries,
        });
      }
      store.add(signed, keys, gift);
      for (const { raw, txHash } of signed) {
        try {
          await this.deps.broadcast(raw!);
        } catch (cause) {
          const none =
            txHash === signed[0]!.txHash &&
            store.drop(
              signed.map((s) => s.txHash),
              gift,
            );
          if (!none) break;
          throw new Refusal(
            "trouble",
            `no server took the transaction: ${(cause as Error).message}`,
            503,
          );
        }
      }
      this.#nextNonce = next;
      return signed.map((s) => s.txHash);
    });
    this.#signing = turn.catch(() => undefined);
    return turn;
  }

  /** Reads what became of a sent transaction and books what it cost. */
  async #settle(sent: Sent): Promise<void> {
    const receipt = await this.#receipt(sent.txHash).catch(() => null);
    if (receipt === null || sent.state !== "pending") return;
    sent.state = receipt.status === "0x1" ? "included" : "reverted";
    sent.blockNumber = Number(receipt.blockNumber);
    sent.landedAt = this.deps.now();
    if (sent.state === "reverted" && sent.kind === "drip")
      this.deps.store.giftFailed(
        giftedTo(Transaction.from(sent.raw!)),
        sent.at,
      );
    sent.wei = (
      BigInt(receipt.gasUsed) * BigInt(receipt.effectiveGasPrice)
    ).toString();
    this.deps.store.save();
    this.deps.log({ event: sent.kind, result: sent.state });
  }

  /** Looks a landed transaction up once more. When its block was dropped it is on its way again. */
  async #confirm(sent: Sent): Promise<void> {
    const receipt = await this.#receipt(sent.txHash).catch(() => undefined);
    if (receipt === undefined) return;
    if (receipt === null) {
      sent.state = "pending";
      sent.blockNumber = null;
      this.deps.log({ event: sent.kind, result: "block-dropped" });
    } else {
      sent.raw = null;
    }
    this.deps.store.save();
  }

  async #receipt(txHash: string) {
    return (await this.deps.rpc("eth_getTransactionReceipt", [txHash])) as {
      status: string;
      blockNumber: string;
      gasUsed: string;
      effectiveGasPrice: string;
    } | null;
  }

  /** Forgets what can no longer land, or has not for an hour, so that what is signed next takes a nonce that can. */
  #dropStuck(): Promise<void> {
    const { store, now, log } = this.deps;
    const old = () => store.pending().filter((s) => now() - s.at > PASSED_MS);
    if (old().length === 0) return Promise.resolve();
    const turn = this.#signing.then(async () => {
      const next = await this.#quantity("eth_getTransactionCount", [
        this.address,
        "latest",
      ]);
      const base = await this.#baseFee();
      for (const sent of old()) {
        const passed = sent.nonce < next;
        const tx = Transaction.from(sent.raw!);
        const cheap = tx.maxFeePerGas! < base;
        if (!passed && !cheap && now() - sent.at < GIVE_UP_MS) continue;
        if (passed) store.close(sent);
        else if (tx.from === this.address) await this.#outbid(tx, base);
        else store.drop([sent.txHash]);
        if (sent.kind === "drip") store.dropDrip(giftedTo(tx));
        log({ event: sent.kind, result: "given-up" });
      }
    });
    this.#signing = turn.catch(() => undefined);
    return turn;
  }

  /**
   * Takes the place of a transaction given up with a transfer of nothing to itself at a price that replaces it: what waits
   * behind it lands, and it never can.
   */
  async #outbid(old: Transaction, base: bigint): Promise<void> {
    const { config, wallet, store, now } = this.deps;
    const more = (wei: bigint) => (wei * 12n) / 10n + 1n;
    const tip = more(old.maxPriorityFeePerGas!);
    const roomy = base * PRICE_ROOM + tip;
    const capped =
      roomy < config.maxGasPriceWei ? roomy : config.maxGasPriceWei;
    const least = more(old.maxFeePerGas!);
    const price = capped > least ? capped : least;
    const tx = Transaction.from(
      await wallet.signTransaction({
        chainId: SEPOLIA_CHAIN_ID,
        type: 2,
        nonce: old.nonce,
        to: this.address,
        gasLimit: 21_000n,
        maxFeePerGas: price,
        maxPriorityFeePerGas: tip,
      }),
    );
    const filler: Sent = {
      txHash: tx.hash!,
      raw: tx.serialized,
      nonce: old.nonce,
      at: now(),
      wei: (21_000n * price).toString(),
      kind: "filler",
      state: "pending",
      blockNumber: null,
    };
    store.replace(old.hash!, filler);
    await this.deps.broadcast(tx.serialized).catch(() => undefined);
  }

  /** Why nothing is being landed now, or `null`. Each reason but the operator's passes by itself. */
  async #paused(): Promise<string | null> {
    const { config, store, now } = this.deps;
    if (existsSync(join(config.stateDir, "pause")))
      return "paused by the operator";
    if (store.failing) return "the relayer cannot write its record";
    if (store.spendsSince(now() - HOUR) >= config.maxSpendsPerHour)
      return "this hour's spends are used";
    if (store.weiSince(now() - DAY) >= config.maxWeiPerDay)
      return "today's gas money is used";
    if ((await this.#baseFee()) + MOST_TIP_WEI > config.maxGasPriceWei)
      return "gas costs more than this relayer pays";
    if (
      (await this.#balance(this.address)) <
      config.maxGasPriceWei * MOST_CALL_GAS
    )
      return "the relayer is out of gas money";
    return null;
  }

  async #baseFee(): Promise<bigint> {
    const block = (await this.deps.rpc("eth_getBlockByNumber", [
      "latest",
      false,
    ])) as { baseFeePerGas: string };
    return BigInt(block.baseFeePerGas);
  }

  /** The server's own suggestion, within bounds: some suggest nothing, some a thousand times what the chain asks. */
  async #tip(): Promise<bigint> {
    const tip = await this.#quantity("eth_maxPriorityFeePerGas", []);
    return tip < LEAST_TIP_WEI
      ? LEAST_TIP_WEI
      : tip > MOST_TIP_WEI
        ? MOST_TIP_WEI
        : tip;
  }

  async #leavesWait(): Promise<boolean> {
    const read = async (name: string) => {
      const data = DARK_POOL_INTERFACE.encodeFunctionData(name);
      const answer = (await this.deps.rpc("eth_call", [
        { to: this.deps.config.pool, data },
        "latest",
      ])) as string;
      return DARK_POOL_INTERFACE.decodeFunctionResult(name, answer);
    };
    const [[next], checkpoint] = await Promise.all([
      read("getNextLeafIndex"),
      read("latestCheckpoint"),
    ]);
    return (next as bigint) > (checkpoint[1] as bigint);
  }

  async #dripsLeft(): Promise<number> {
    const { drip } = this.deps.config;
    if (drip === null) return 0;
    const [wei, units, gift] = await Promise.all([
      this.#balance(this.address),
      this.#tokens(this.address),
      this.#giftWei(drip),
    ]);
    const spare = wei > drip.keepWei ? wei - drip.keepWei : 0n;
    // Money on its way out still shows in the balance.
    const leaving = this.deps.store
      .pending()
      .filter((p) => p.kind === "drip")
      .map((p) => Transaction.from(p.raw!).data === "0x");
    const ofEth = leaving.filter(Boolean).length;
    const byMoney = [
      Number(spare / gift) - ofEth,
      Number(units / drip.tokenAmount) - (leaving.length - ofEth),
    ];
    const today =
      drip.perDay - this.deps.store.dripsSince(this.deps.now() - DAY);
    return Math.max(0, Math.min(today, ...byMoney));
  }

  #balance(address: string): Promise<bigint> {
    return this.#quantity("eth_getBalance", [address, "latest"]);
  }

  async #tokens(address: string): Promise<bigint> {
    return this.#quantity("eth_call", [
      {
        to: this.deps.config.drip!.token,
        data: TOKEN.encodeFunctionData("balanceOf", [address]),
      },
      "latest",
    ]);
  }

  async #quantity(method: string, params: unknown[]): Promise<bigint> {
    return BigInt((await this.deps.rpc(method, params)) as string);
  }
}
