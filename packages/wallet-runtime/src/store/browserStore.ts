import { WalletRuntimeError } from "../errors.js";
import type { RuntimeStore } from "./runtimeStore.js";

const DATABASE = "howl-wallet";
const ROWS = "rows";
const KEYS = "keys";
const PHRASE = "phrase";
const NONCE_BYTES = 12;

function request<T>(r: IDBRequest<T>): Promise<T> {
  return new Promise((resolve, reject) => {
    r.onsuccess = () => resolve(r.result);
    r.onerror = () => reject(r.error ?? new Error("IndexedDB request failed"));
  });
}

/** What the browser says when its storage is full, cleared or closed, as the wallet's own error. */
async function kept<T>(work: () => Promise<T>): Promise<T> {
  try {
    return await work();
  } catch (cause) {
    if (cause instanceof WalletRuntimeError) throw cause;
    throw new WalletRuntimeError(
      "STORE_FAILED",
      `this browser keeps nothing for the wallet now (${cause instanceof Error && cause.message !== "" ? cause.message : "its storage is full, blocked or was cleared"}); allow site data, free some space and reload the page`,
      {},
      cause,
    );
  }
}

/** Resolves once the transaction is on disk; a transaction cut short leaves none of its writes. */
function committed(tx: IDBTransaction): Promise<void> {
  return new Promise((resolve, reject) => {
    tx.oncomplete = () => resolve();
    tx.onabort = () =>
      reject(tx.error ?? new Error("IndexedDB transaction aborted"));
  });
}

function openDatabase(name: string): Promise<IDBDatabase> {
  const open = indexedDB.open(name, 1);
  open.onupgradeneeded = () => {
    open.result.createObjectStore(ROWS);
    open.result.createObjectStore(KEYS);
  };
  return new Promise((resolve, reject) => {
    open.onblocked = () =>
      reject(
        new WalletRuntimeError(
          "STORE_LOCKED",
          "another tab of this browser holds the wallet's storage; close it and try again",
        ),
      );
    open.onerror = () => reject(open.error ?? new Error("IndexedDB: no open"));
    open.onsuccess = () => {
      // Another tab that deletes or upgrades the database would wait for this one for ever.
      open.result.onversionchange = () => open.result.close();
      resolve(open.result);
    };
  });
}

/**
 * `RuntimeStore` in this browser's IndexedDB. `setMany` is one database transaction, durable before it resolves: a tab
 * that dies inside it leaves every row as it was. It stores what it is given as it is given; private rows go through
 * `SealedStore`.
 */
export class BrowserStore implements RuntimeStore {
  private constructor(private readonly db: IDBDatabase) {}

  static async open(name: string = DATABASE): Promise<BrowserStore> {
    return new BrowserStore(await kept(() => openDatabase(name)));
  }

  async get(key: string): Promise<string | null> {
    const value: unknown = await kept(() =>
      request(this.db.transaction(ROWS).objectStore(ROWS).get(key)),
    );
    return typeof value === "string" ? value : null;
  }

  async set(key: string, value: string): Promise<void> {
    await this.setMany([[key, value]]);
  }

  async setMany(
    entries: readonly (readonly [string, string | null])[],
  ): Promise<void> {
    if (entries.length === 0) return;
    await kept(async () => {
      const tx = this.db.transaction(ROWS, "readwrite", {
        durability: "strict",
      });
      const done = committed(tx);
      const rows = tx.objectStore(ROWS);
      for (const [key, value] of entries)
        if (value === null) rows.delete(key);
        else rows.put(value, key);
      await done;
    });
  }

  close(): void {
    this.db.close();
  }

  /** Empties every wallet's rows and leaves the phrase. */
  async clear(): Promise<void> {
    const tx = this.db.transaction(ROWS, "readwrite", { durability: "strict" });
    const done = committed(tx);
    tx.objectStore(ROWS).clear();
    await done;
  }

  /**
   * Keeps the recovery phrase in this browser, encrypted under a key no script can export. It guards against a glance
   * at the storage and no more: whoever runs code on this page's origin can ask for the phrase, and whoever copies this
   * browser's files can decrypt it, for a while also after it is forgotten. So this is for testnet wallets. A browser
   * keeps one phrase: a second one is refused until the first is forgotten.
   */
  async savePhrase(phrase: string): Promise<void> {
    const key = await crypto.subtle.generateKey(
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"],
    );
    const iv = crypto.getRandomValues(new Uint8Array(NONCE_BYTES));
    const sealed = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv },
      key,
      new TextEncoder().encode(phrase),
    );
    const tx = this.db.transaction(KEYS, "readwrite", { durability: "strict" });
    const done = committed(tx);
    tx.objectStore(KEYS).add({ key, iv, sealed }, PHRASE);
    try {
      await done;
    } catch (cause) {
      const kept = await this.loadPhrase();
      if (kept === null) throw cause;
      if (kept !== phrase)
        throw new WalletRuntimeError(
          "STORE_LOCKED",
          "this browser keeps another wallet; write its phrase down and forget it first",
          {},
          cause,
        );
    }
  }

  /** The saved phrase, or null when this browser holds none. */
  async loadPhrase(): Promise<string | null> {
    const held = (await request(
      this.db.transaction(KEYS).objectStore(KEYS).get(PHRASE),
    )) as
      | { key: CryptoKey; iv: Uint8Array<ArrayBuffer>; sealed: ArrayBuffer }
      | undefined;
    if (held === undefined) return null;
    try {
      return new TextDecoder().decode(
        await crypto.subtle.decrypt(
          { name: "AES-GCM", iv: held.iv },
          held.key,
          held.sealed,
        ),
      );
    } catch (cause) {
      throw new WalletRuntimeError(
        "STORE_UNREADABLE",
        "the recovery phrase saved in this browser does not open; type the phrase again",
        {},
        cause,
      );
    }
  }

  async forgetPhrase(): Promise<void> {
    const tx = this.db.transaction(KEYS, "readwrite", { durability: "strict" });
    const done = committed(tx);
    tx.objectStore(KEYS).delete(PHRASE);
    await done;
  }
}

/** A page that reloads asks again while its old worker is still ending; a tab that keeps the wallet longer holds it. */
const HANDOVER_MS = 2_000;

/**
 * Holds `name` for this tab until the returned function is called or the tab goes away. A second tab that asks is
 * refused, so two tabs never build payments from one wallet's rows.
 */
export async function holdWallet(name: string): Promise<() => void> {
  let release: () => void = () => undefined;
  const held = new Promise<void>((resolve) => {
    release = resolve;
  });
  await new Promise<void>((resolve, reject) => {
    navigator.locks
      .request(
        `howl.${name}`,
        { signal: AbortSignal.timeout(HANDOVER_MS) },
        async () => {
          resolve();
          await held;
        },
      )
      .catch((cause: unknown) =>
        reject(
          (cause as { name?: unknown }).name === "TimeoutError"
            ? new WalletRuntimeError(
                "STORE_LOCKED",
                "this wallet is open in another tab of this browser; use that tab, or close it and try again",
                { wallet: name },
                cause,
              )
            : cause,
        ),
      );
  });
  return release;
}
