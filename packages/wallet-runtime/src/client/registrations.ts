import { getAddress } from "ethers";
import { parseDeploymentRef } from "@hisoka/howl-protocol";
import { type RuntimeStore, runtimeKey } from "../store/runtimeStore.js";
import type { PoolConfig } from "./config.js";
import { ClientError } from "./errors.js";

/** A keystore registration this wallet sent. The slot and number give the account back: `acc_secret` derives from the
 *  seed and the number, the account id from both. */
export interface SentRegistration {
  readonly keystore: string;
  readonly slot: bigint;
  readonly n: bigint;
  readonly accountId: bigint;
  /** Whether a receipt showed it on chain: a landed one the chain no longer holds was displaced by a reorganisation,
   *  one that never landed is an attempt the next registration takes up. */
  readonly landed: boolean;
  /** The transaction that carried it, once the node named one: while that one is in no block, no second is sent. */
  readonly txHash: string | null;
}

/** The store of a session that is given none: it lasts as long as the client. */
export class SessionStore implements RuntimeStore {
  readonly #entries = new Map<string, string>();

  async get(key: string): Promise<string | null> {
    return this.#entries.get(key) ?? null;
  }

  async set(key: string, value: string): Promise<void> {
    this.#entries.set(key, value);
  }

  async setMany(
    entries: readonly (readonly [string, string | null])[],
  ): Promise<void> {
    for (const [key, value] of entries)
      if (value === null) this.#entries.delete(key);
      else this.#entries.set(key, value);
  }
}

const DECIMAL = /^(?:0|[1-9][0-9]*)$/;
const TX_HASH = /^0x[0-9a-f]{64}$/;

function parsed(value: unknown): SentRegistration {
  const r = (value ?? {}) as Record<string, unknown>;
  const word = (name: string): bigint => {
    const text = r[name];
    if (typeof text !== "string" || !DECIMAL.test(text))
      throw new TypeError(`${name} is not a decimal number`);
    return BigInt(text);
  };
  if (typeof r.keystore !== "string" || typeof r.landed !== "boolean")
    throw new TypeError("a registration lacks its keystore or landed flag");
  const txHash = r.txHash ?? null;
  if (txHash !== null && (typeof txHash !== "string" || !TX_HASH.test(txHash)))
    throw new TypeError("txHash is not a transaction hash");
  return {
    keystore: getAddress(r.keystore),
    slot: word("slot"),
    n: word("n"),
    accountId: word("accountId"),
    landed: r.landed,
    txHash,
  };
}

/** The registrations this wallet sent on one pool, written before each is proven and kept for good, so any later sync
 *  can tell one the chain dropped from one that never was. */
export class RegistrationLog {
  readonly #store: RuntimeStore;
  readonly #key: string;

  constructor(store: RuntimeStore, config: PoolConfig) {
    this.#store = store;
    this.#key = runtimeKey(
      parseDeploymentRef({
        domain_version: 1,
        chain_id: config.chainId.toString(),
        dark_pool: config.pool.toLowerCase(),
        deployment_block: config.startBlock.toString(),
      }),
      "registrations",
    );
  }

  async all(): Promise<SentRegistration[]> {
    const text = await this.#store.get(this.#key);
    if (text === null) return [];
    try {
      const rows: unknown = JSON.parse(text);
      if (!Array.isArray(rows)) throw new TypeError("it is not a list");
      return rows.map(parsed);
    } catch (cause) {
      throw new ClientError(
        "CONFIG",
        `the stored registrations under ${this.#key} do not read (${cause instanceof Error ? cause.message : String(cause)}); restore the store or delete that entry`,
        { key: this.#key },
        cause,
      );
    }
  }

  async put(registration: SentRegistration): Promise<void> {
    await this.#write([...(await this.#without(registration)), registration]);
  }

  async drop(registration: SentRegistration): Promise<void> {
    await this.#write(await this.#without(registration));
  }

  async #without(r: SentRegistration): Promise<SentRegistration[]> {
    return (await this.all()).filter(
      (x) => x.keystore !== r.keystore || x.accountId !== r.accountId,
    );
  }

  async #write(rows: readonly SentRegistration[]): Promise<void> {
    await this.#store.set(
      this.#key,
      JSON.stringify(rows, (_, v: unknown) =>
        typeof v === "bigint" ? v.toString() : v,
      ),
    );
  }
}
