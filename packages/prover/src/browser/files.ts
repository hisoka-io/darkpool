import { ProverFileError } from "../errors.js";
import type { PinnedFile } from "./manifest.js";

/** Where checked files are kept between visits: the part of the Cache API this needs. */
export interface FileStore {
  match(key: string): Promise<Response | undefined>;
  put(key: string, response: Response): Promise<void>;
  delete(key: string): Promise<boolean>;
}

export interface PinnedFilesDeps {
  /** The folders the files are served from, each ending in a slash. A folder that stalls, answers with an error or
   *  sends other bytes than the pin gives way to the next. */
  readonly bases: readonly string[];
  readonly fetch: typeof fetch;
  /** Null keeps the files in memory for this session only. */
  readonly store: FileStore | null;
  /** A host that sends nothing for this long has failed. */
  readonly stallMs: number;
  /** Bytes that arrived from the network, as they arrive. */
  readonly received: (file: PinnedFile, bytes: number) => void;
}

/** The name of the browser cache the checked files are kept in. */
export const PROVER_CACHE = "howl-prover";

/** How long the thread runs freely after a limit has passed before the limit counts: a proof blocks its thread for
 *  seconds, and what arrived meanwhile is only seen once the thread is free again. */
const FREE_THREAD_MS = 1_000;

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
      timer = setTimeout(() => {
        timer = setTimeout(() => reject(late()), FREE_THREAD_MS);
      }, ms);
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
  /** Checked files the store refused to keep, held for this session so that they are not asked for again. */
  readonly #refused = new Map<string, Uint8Array<ArrayBuffer>>();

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
    const failures: ProverFileError[] = [];
    for (const base of this.#deps.bases) {
      try {
        return await this.#downloadFrom(base, file);
      } catch (err) {
        if (!(err instanceof ProverFileError)) throw err;
        failures.push(err);
      }
    }
    if (failures.length === 1) throw failures[0];
    throw new ProverFileError(
      file.path,
      `none of ${failures.length} folders served it (${failures.map((f) => f.message).join("; ")})`,
    );
  }

  async #downloadFrom(
    base: string,
    file: PinnedFile,
  ): Promise<Uint8Array<ArrayBuffer>> {
    const { stallMs } = this.#deps;
    const url = new URL(file.path, base).href;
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

  /** Downloads the file, kept copy or not, and keeps it; a store that refuses it leaves it held in memory. */
  async fetch(file: PinnedFile): Promise<Uint8Array<ArrayBuffer>> {
    const body = await this.#download(file);
    const key = this.#key(file);
    try {
      await this.#store.put(key, new Response(body));
      this.#refused.delete(key);
    } catch {
      this.#refused.set(key, body);
    }
    return body;
  }

  /** True when the file is kept from an earlier fetch; its bytes are checked when they are read. */
  async holds(file: PinnedFile): Promise<boolean> {
    const key = this.#key(file);
    return (
      this.#refused.has(key) ||
      (await this.#store.match(key).catch(() => undefined)) !== undefined
    );
  }

  /** Fetches the file unless it is kept already. */
  async ensure(file: PinnedFile): Promise<void> {
    if (!(await this.holds(file))) await this.fetch(file);
  }

  /** Fetches, one after the other and in the order given, every file that is not kept yet. */
  async ensureAll(files: readonly PinnedFile[]): Promise<void> {
    for (const file of files) await this.ensure(file);
  }

  /** The kept bytes when they match the pin; a kept copy that does not is dropped. Null when nothing is kept. */
  async kept(file: PinnedFile): Promise<Uint8Array<ArrayBuffer> | null> {
    const key = this.#key(file);
    const refused = this.#refused.get(key);
    if (refused !== undefined) return refused;
    const held = await this.#store.match(key).catch(() => undefined);
    if (held === undefined) return null;
    const body = new Uint8Array(await held.arrayBuffer());
    if (await this.#matches(file, body)) return body;
    await this.#store.delete(key).catch(() => false);
    return null;
  }

  /** The pinned bytes, fetched when no good copy is kept. */
  async read(file: PinnedFile): Promise<Uint8Array<ArrayBuffer>> {
    return (await this.kept(file)) ?? this.fetch(file);
  }
}
