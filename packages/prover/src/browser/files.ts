import { ProverFileError } from "../errors.js";
import type { PinnedFile } from "./manifest.js";

/** Where checked files are kept between visits: the part of the Cache API this needs. */
export interface FileStore {
  match(key: string): Promise<Response | undefined>;
  put(key: string, response: Response): Promise<void>;
  delete(key: string): Promise<boolean>;
}

export interface PinnedFilesDeps {
  /** The folder the files are served from, ending in a slash. */
  readonly base: string;
  readonly fetch: typeof fetch;
  /** Null keeps the files in memory for this session only. */
  readonly store: FileStore | null;
  /** A host that sends nothing for this long has failed. */
  readonly stallMs: number;
  /** Bytes that arrived from the network, as they arrive. */
  readonly received: (file: PinnedFile, bytes: number) => void;
}

export const PROVER_CACHE = "howl-prover";

/** Settles with `work`, or fails once `ms` pass without it. */
export function within<T>(
  work: Promise<T>,
  ms: number,
  late: () => Error,
): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  return Promise.race([
    work,
    new Promise<never>((_, reject) => {
      timer = setTimeout(() => reject(late()), ms);
    }),
  ]).finally(() => clearTimeout(timer));
}

const hex = (bytes: ArrayBuffer): string =>
  Array.from(new Uint8Array(bytes), (b) =>
    b.toString(16).padStart(2, "0"),
  ).join("");

export async function sha256Hex(
  bytes: Uint8Array<ArrayBuffer>,
): Promise<string> {
  return hex(await crypto.subtle.digest("SHA-256", bytes));
}

class MemoryStore implements FileStore {
  readonly #held = new Map<string, Uint8Array<ArrayBuffer>>();

  async match(key: string): Promise<Response | undefined> {
    const body = this.#held.get(key);
    return body === undefined ? undefined : new Response(body);
  }

  async put(key: string, response: Response): Promise<void> {
    this.#held.set(key, new Uint8Array(await response.arrayBuffer()));
  }

  async delete(key: string): Promise<boolean> {
    return this.#held.delete(key);
  }
}

/** The prover's files by their pins: fetched once, kept by hash, and checked again on every read. */
export class PinnedFiles {
  readonly #deps: PinnedFilesDeps;
  readonly #store: FileStore;

  constructor(deps: PinnedFilesDeps) {
    this.#deps = deps;
    this.#store = deps.store ?? new MemoryStore();
  }

  #key(file: PinnedFile): string {
    return `/${PROVER_CACHE}/${file.sha256}`;
  }

  async #matches(
    file: PinnedFile,
    body: Uint8Array<ArrayBuffer>,
  ): Promise<boolean> {
    return (
      body.length === file.bytes && (await sha256Hex(body)) === file.sha256
    );
  }

  async #download(file: PinnedFile): Promise<Uint8Array<ArrayBuffer>> {
    const { stallMs } = this.#deps;
    const url = new URL(file.path, this.#deps.base).href;
    const quiet = () =>
      new ProverFileError(file.path, `${url} sent nothing for ${stallMs} ms`);
    const stop = new AbortController();
    try {
      const res = await within(
        this.#deps.fetch(url, {
          signal: stop.signal,
          cache: "no-store",
          credentials: "omit",
          referrerPolicy: "no-referrer",
        }),
        stallMs,
        quiet,
      );
      if (!res.ok || res.body === null)
        throw new ProverFileError(file.path, `${url} answered ${res.status}`);
      const body = new Uint8Array(file.bytes);
      const reader = res.body.getReader();
      let got = 0;
      for (;;) {
        const { done, value } = await within(reader.read(), stallMs, quiet);
        if (done) break;
        if (got + value.length > file.bytes)
          throw new ProverFileError(
            file.path,
            `${url} sent more than the ${file.bytes} bytes the manifest names`,
          );
        body.set(value, got);
        got += value.length;
        this.#deps.received(file, value.length);
      }
      if (got !== file.bytes)
        throw new ProverFileError(
          file.path,
          `${url} sent ${got} bytes, the manifest names ${file.bytes}`,
        );
      const sha256 = await sha256Hex(body);
      if (sha256 !== file.sha256)
        throw new ProverFileError(
          file.path,
          `${url} sent sha256 ${sha256}, the manifest pins ${file.sha256}`,
        );
      return body;
    } catch (err) {
      if (err instanceof ProverFileError) throw err;
      throw new ProverFileError(
        file.path,
        `${url} could not be fetched (${err instanceof Error ? err.message : String(err)})`,
        err,
      );
    } finally {
      stop.abort();
    }
  }

  async #fetchAndKeep(file: PinnedFile): Promise<Uint8Array<ArrayBuffer>> {
    const body = await this.#download(file);
    await this.#store
      .put(this.#key(file), new Response(body))
      .catch(() => undefined);
    return body;
  }

  /** True when the file is kept from an earlier fetch; its bytes are checked when they are read. */
  async holds(file: PinnedFile): Promise<boolean> {
    return (
      (await this.#store.match(this.#key(file)).catch(() => undefined)) !==
      undefined
    );
  }

  /** Fetches the file unless it is kept already. */
  async ensure(file: PinnedFile): Promise<void> {
    if (!(await this.holds(file))) await this.#fetchAndKeep(file);
  }

  /** Fetches, one after the other and in the order given, every file that is not kept yet. */
  async ensureAll(files: readonly PinnedFile[]): Promise<void> {
    for (const file of files) await this.ensure(file);
  }

  /** The pinned bytes; a kept copy that no longer matches its pin is dropped and fetched again. */
  async read(file: PinnedFile): Promise<Uint8Array<ArrayBuffer>> {
    const key = this.#key(file);
    const held = await this.#store.match(key).catch(() => undefined);
    if (held !== undefined) {
      const body = new Uint8Array(await held.arrayBuffer());
      if (await this.#matches(file, body)) return body;
      await this.#store.delete(key).catch(() => false);
    }
    return this.#fetchAndKeep(file);
  }
}
