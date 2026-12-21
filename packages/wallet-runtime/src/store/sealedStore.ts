import {
  GCM_NONCE_BYTES,
  hkdfExpand,
  selectBackend,
  type CryptoBackend,
} from "@hisoka/pss-client";
import { getBytes, hexlify } from "ethers";
import { WalletRuntimeError } from "../errors.js";
import type { RuntimeStore } from "./runtimeStore.js";

const LABELS = {
  wallet: "hisoka.howl.store.wallet",
  names: "hisoka.howl.store.names",
  rows: "hisoka.howl.store.rows",
} as const;
const KEY_BYTES = 32;
const WALLET_ID_BYTES = 16;

const utf8 = (text: string): Uint8Array => new TextEncoder().encode(text);

/** A public name for the wallet `stateKey` belongs to: it names the wallet's rows and its lock, and opens nothing. */
export async function walletIdOf(stateKey: Uint8Array): Promise<string> {
  return hexlify(
    await hkdfExpand(
      await selectBackend(),
      stateKey,
      utf8(LABELS.wallet),
      WALLET_ID_BYTES,
    ),
  ).slice(2);
}

/**
 * A `RuntimeStore` over another one that shows nothing of what it keeps: each value is sealed with AES-GCM under a key
 * expanded from the wallet's state key, bound to its row, and each row name is the HMAC of the caller's key, so a name
 * built from a nullifier or a payee gives neither away. `prefix` stays readable: the deployment and the wallet id.
 */
export class SealedStore implements RuntimeStore {
  /** Sealing takes longer for a larger batch: each write waits for the one before, so the later one wins. */
  #written: Promise<void> = Promise.resolve();

  private constructor(
    private readonly inner: RuntimeStore,
    private readonly prefix: string,
    private readonly backend: CryptoBackend,
    private readonly nameKey: Uint8Array,
    private readonly rowKey: Uint8Array,
  ) {}

  static async open(
    inner: RuntimeStore,
    prefix: string,
    stateKey: Uint8Array,
  ): Promise<SealedStore> {
    const backend = await selectBackend();
    const key = (label: string) =>
      hkdfExpand(backend, stateKey, utf8(label), KEY_BYTES);
    return new SealedStore(
      inner,
      prefix,
      backend,
      await key(LABELS.names),
      await key(LABELS.rows),
    );
  }

  async #name(key: string): Promise<string> {
    const mac = await this.backend.hmacSha256(this.nameKey, utf8(key));
    return `${this.prefix}.${hexlify(mac).slice(2)}`;
  }

  async #seal(name: string, value: string): Promise<string> {
    const nonce = this.backend.randomBytes(GCM_NONCE_BYTES);
    const sealed = await this.backend.aesGcmSeal(
      this.rowKey,
      nonce,
      utf8(name),
      utf8(value),
    );
    return hexlify(new Uint8Array([...nonce, ...sealed]));
  }

  async get(key: string): Promise<string | null> {
    const name = await this.#name(key);
    const held = await this.inner.get(name);
    if (held === null) return null;
    try {
      const bytes = getBytes(held);
      const opened = await this.backend.aesGcmOpen(
        this.rowKey,
        bytes.slice(0, GCM_NONCE_BYTES),
        utf8(name),
        bytes.slice(GCM_NONCE_BYTES),
      );
      return new TextDecoder("utf-8", { ignoreBOM: true }).decode(opened);
    } catch (cause) {
      throw new WalletRuntimeError(
        "STORE_UNREADABLE",
        "a stored row does not open under this wallet's key: it was changed or damaged; clear this wallet's storage and open it from its phrase",
        { row: name },
        cause,
      );
    }
  }

  async set(key: string, value: string): Promise<void> {
    await this.setMany([[key, value]]);
  }

  async setMany(
    entries: readonly (readonly [string, string | null])[],
  ): Promise<void> {
    const sealed = Promise.all(
      entries.map(async ([key, value]) => {
        const name = await this.#name(key);
        return [
          name,
          value === null ? null : await this.#seal(name, value),
        ] as const;
      }),
    );
    const written = this.#written.then(async () =>
      this.inner.setMany(await sealed),
    );
    this.#written = written.catch(() => undefined);
    await written;
  }
}
