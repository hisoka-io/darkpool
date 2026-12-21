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
import { type RelayerConfig, SEPOLIA_CHAIN_ID } from "./config.js";
import { Refusal } from "./refusal.js";
import { isRevert } from "./rpc.js";
import type { Sent, Store } from "./store.js";

const HOUR = 3_600_000;
const DAY = 24 * HOUR;
/** Simulations that may run at once; a caller past them is told to come back. */
const MAX_IN_HAND = 16;
/** A transaction offers, and is booked at, this many times the present base fee, so it lands through a climb. */
const PRICE_ROOM = 10n;
/** No honest call needs more; a payee contract could otherwise burn the day's gas money in one withdraw. */
const MOST_CALL_GAS = 3_000_000n;
/** After a checkpoint that reverted, the next one waits this long. */
const UPKEEP_REST_MS = 10 * 60_000;
const LEAST_TIP_WEI = 10_000_000n;
const MOST_TIP_WEI = 100_000_000n;
const RECEIPT_POLL_MS = 3_000;
const RECEIPT_TIMEOUT_MS = 180_000;
/** Refusals kept for a caller whose answer was lost. */
const REFUSALS_KEPT = 1_000;

const TOKEN = new Interface([
  "function balanceOf(address) view returns (uint256)",
  "function transfer(address,uint256) returns (bool)",
]);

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
  readonly #inHand = new Map<string, Promise<string>>();
  readonly #refusals = new Map<string, Refusal>();
  /** Signing runs one at a time, so no two transactions share a nonce. */
  #signing: Promise<unknown> = Promise.resolve();
  #nextNonce = 0;
  #upkeep = false;

  constructor(private readonly deps: RelayerDeps) {
    this.address = deps.wallet.address;
    for (const { raw, nonce } of deps.store.pending())
      if (raw !== null && Transaction.from(raw).from === this.address)
        this.#nextNonce = Math.max(this.#nextNonce, nonce + 1);
  }

  async info() {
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
              wei: drip.wei.toString(),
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
    for (const key of keys) {
      const running = this.#inHand.get(key);
      if (running !== undefined) return running;
    }
    for (const key of call.nullifiers.length > 0 ? keys : []) {
      const before = this.deps.store.find(key);
      if (before !== undefined && before.state !== "reverted") {
        this.deps.store.alias(call.hash, before.txHash);
        this.deps.log({ event: "submit", result: "repeat" });
        return before.txHash;
      }
    }
    const landing = this.#land(call);
    for (const key of keys) this.#inHand.set(key, landing);
    try {
      return await landing;
    } catch (cause) {
      const refusal =
        cause instanceof Refusal
          ? cause
          : new Refusal(
              "trouble",
              "the relayer could not reach the chain",
              503,
            );
      this.#refusals.set(call.hash, refusal);
      if (this.#refusals.size > REFUSALS_KEPT)
        this.#refusals.delete(this.#refusals.keys().next().value!);
      this.deps.log({ event: "submit", result: refusal.error });
      throw refusal;
    } finally {
      for (const key of keys) this.#inHand.delete(key);
    }
  }

  async status(hash: string): Promise<CallStatus> {
    const sent = this.deps.store.find(hash);
    if (sent !== undefined) {
      if (sent.state === "pending") await this.#settle(sent);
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

  /** Test money, once per address, for one that holds neither the token nor ETH. */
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
    if (store.hadDrip(to))
      return refuse("already-given", "this address had its test money");
    const paused = await this.#paused();
    if (paused !== null) return refuse("paused", paused, 503);
    if (store.dripsSince(now() - DAY) >= drip.perDay)
      return refuse("used-up-today", "today's test money is given", 429);
    if ((await this.#dripsLeft()) < 1)
      return refuse("used-up", "the test money is given", 429);
    const [wei, units] = await Promise.all([
      this.#balance(to),
      this.#tokens(to),
    ]);
    if (wei > 0n || units > 0n)
      return refuse("holds-money", "the address already holds test money");
    if (store.hadDrip(to))
      return refuse("already-given", "this address had its test money");
    if (store.dripsSince(now() - DAY) >= drip.perDay)
      return refuse("used-up-today", "today's test money is given", 429);
    store.addDrip(to, now());
    const hashes = await this.#send(
      [
        {
          to: drip.token,
          data: TOKEN.encodeFunctionData("transfer", [to, drip.tokenAmount]),
          gas: 100_000n,
        },
        { to, data: "0x", gas: 21_000n, value: drip.wei },
      ],
      "drip",
      [],
    ).catch((cause: unknown) => {
      store.dropDrip(to);
      throw cause;
    });
    log({ event: "drip", result: "given" });
    return hashes;
  }

  /** Saves a checkpoint when leaves wait for one, and follows up what was sent. Runs on a timer. */
  async tend(): Promise<void> {
    if (this.#upkeep) return;
    this.#upkeep = true;
    try {
      const { store, now } = this.deps;
      for (const sent of store.pending()) {
        await this.#settle(sent);
        if (sent.state === "pending" && now() - sent.at > 30_000 && sent.raw)
          await this.deps.broadcast(sent.raw).catch(() => undefined);
      }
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
    if (this.#inHand.size >= MAX_IN_HAND * 3)
      throw new Refusal("busy", "too many calls at once; try again", 503);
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
    const kind = call.nullifiers.length === 0 ? "upkeep" : "spend";
    const hash = await this.#simulateAndSend(call, kind, [
      call.hash,
      ...call.nullifiers,
    ]);
    log({
      event: "submit",
      result: "sent",
      hour: store.spendsSince(now() - HOUR),
    });
    return hash;
  }

  /** The wallet's own submitter simulates, sets the gas and sends; its hash comes back at once, its outcome later. */
  #simulateAndSend(
    call: PoolCall,
    kind: Sent["kind"],
    keys: readonly string[],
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
            if (ready.gas! > MOST_CALL_GAS)
              throw new Refusal(
                "too-much-gas",
                `a call may use ${MOST_CALL_GAS} gas`,
              );
            const [hash] = (await this.#send([ready], kind, keys)) as [string];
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
   * first, nothing was sent; a later one that is refused stays on record and is sent again on the timer.
   */
  #send(
    calls: readonly OutgoingCall[],
    kind: Sent["kind"],
    keys: readonly string[],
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
      const first = Math.max(Number(count), this.#nextNonce);
      const signed: Transaction[] = [];
      for (const call of calls) {
        if (call.gas === undefined)
          throw new Error("the call has no gas limit");
        const nonce = first + signed.length;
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
        signed.push(tx);
        store.add(
          {
            txHash: tx.hash!,
            raw: tx.serialized,
            nonce,
            at: now(),
            wei: (call.gas * price).toString(),
            kind,
            state: "pending",
            blockNumber: null,
          },
          keys,
        );
      }
      for (const tx of signed) {
        try {
          await this.deps.broadcast(tx.serialized);
        } catch (cause) {
          if (tx !== signed[0]) break;
          for (const { hash } of signed) store.drop(hash!);
          throw new Refusal(
            "trouble",
            `no server took the transaction: ${(cause as Error).message}`,
            503,
          );
        }
      }
      this.#nextNonce = first + signed.length;
      return signed.map((tx) => tx.hash!);
    });
    this.#signing = turn.catch(() => undefined);
    return turn;
  }

  /** Reads what became of a sent transaction and books what it cost. */
  async #settle(sent: Sent): Promise<void> {
    const receipt = (await this.deps
      .rpc("eth_getTransactionReceipt", [sent.txHash])
      .catch(() => null)) as {
      status: string;
      blockNumber: string;
      gasUsed: string;
      effectiveGasPrice: string;
    } | null;
    if (receipt === null || sent.state !== "pending") return;
    sent.state = receipt.status === "0x1" ? "included" : "reverted";
    sent.blockNumber = Number(receipt.blockNumber);
    sent.wei = (
      BigInt(receipt.gasUsed) * BigInt(receipt.effectiveGasPrice)
    ).toString();
    sent.raw = null;
    this.deps.store.save();
    this.deps.log({ event: sent.kind, result: sent.state });
  }

  /** Why nothing is being landed now, or `null`. Each reason but the operator's passes by itself. */
  async #paused(): Promise<string | null> {
    const { config, store, now } = this.deps;
    if (existsSync(join(config.stateDir, "pause")))
      return "paused by the operator";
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
    const [wei, units] = await Promise.all([
      this.#balance(this.address),
      this.#tokens(this.address),
    ]);
    const spare = wei > drip.keepWei ? wei - drip.keepWei : 0n;
    const byMoney = [spare / drip.wei, units / drip.tokenAmount];
    // Money on its way out still shows in the balance.
    const leaving = Math.ceil(
      this.deps.store.pending().filter((p) => p.kind === "drip").length / 2,
    );
    const today =
      drip.perDay - this.deps.store.dripsSince(this.deps.now() - DAY);
    return Math.max(
      0,
      Math.min(today, ...byMoney.map((n) => Number(n) - leaving)),
    );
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
