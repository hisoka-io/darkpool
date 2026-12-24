// A prover site held in memory: files by path, a server that records what it is asked, and a store like the Cache API.
import { createHash } from "node:crypto";
import type { FileStore } from "../../browser/files.js";
import {
  PROVER_MANIFEST_FORMAT,
  type PinnedFile,
  type ProverManifest,
} from "../../browser/manifest.js";

export const BASE = "https://page.example/prover/";

export const pin = (path: string, body: Uint8Array): PinnedFile => ({
  path,
  sha256: createHash("sha256").update(body).digest("hex"),
  bytes: body.length,
});

export const bytes = (text: string): Uint8Array<ArrayBuffer> =>
  new Uint8Array(new TextEncoder().encode(text));

export class Server {
  readonly asked: string[] = [];
  /** The options of every request, in the order of `asked`. */
  readonly options: (RequestInit | undefined)[] = [];
  readonly files = new Map<string, Uint8Array>();
  /** Paths the server opens and then sends nothing for. */
  readonly quiet = new Set<string>();
  /** Paths the server answers only once their promise settles. */
  readonly held = new Map<string, Promise<void>>();
  /** The most responses that were being sent at one time. */
  mostOpen = 0;
  #open = 0;

  constructor(readonly base: string = BASE) {}

  add(path: string, body: Uint8Array): PinnedFile {
    this.files.set(path, body);
    return pin(path, body);
  }

  readonly fetch: typeof fetch = async (input, init) => {
    const path = String(input).slice(this.base.length);
    this.asked.push(path);
    this.options.push(init);
    await this.held.get(path);
    if (this.quiet.has(path))
      return new Response(
        new ReadableStream({
          start(controller) {
            init?.signal?.addEventListener("abort", () =>
              controller.error(new Error("aborted")),
            );
          },
        }),
      );
    const body = this.files.get(path);
    if (body === undefined) return new Response(null, { status: 404 });
    this.#open += 1;
    this.mostOpen = Math.max(this.mostOpen, this.#open);
    return new Response(
      new ReadableStream(
        {
          pull: (controller) => {
            controller.enqueue(new Uint8Array(body));
            controller.close();
            this.#open -= 1;
          },
        },
        { highWaterMark: 0 },
      ),
    );
  };
}

/** One `fetch` over several servers, each asked for what lies under its own folder. */
export const routed =
  (...servers: Server[]): typeof fetch =>
  (input, init) => {
    const server = servers.find((s) => String(input).startsWith(s.base));
    if (server === undefined) throw new Error(`no server for ${String(input)}`);
    return server.fetch(input, init);
  };

export class Store implements FileStore {
  readonly held = new Map<string, Uint8Array<ArrayBuffer>>();
  /** A store out of room: it keeps what it holds and refuses anything more. */
  full = false;

  async match(key: string): Promise<Response | undefined> {
    const body = this.held.get(key);
    return body === undefined ? undefined : new Response(body);
  }

  async put(key: string, response: Response): Promise<void> {
    if (this.full)
      throw new DOMException("the store is full", "QuotaExceededError");
    this.held.set(key, new Uint8Array(await response.arrayBuffer()));
  }

  async delete(key: string): Promise<boolean> {
    return this.held.delete(key);
  }
}

/** `wasm` with a custom section that holds `label`: the same program in other bytes. */
function labelled(wasm: Uint8Array, label: string): Uint8Array {
  const name = bytes(label);
  return new Uint8Array([...wasm, 0, name.length + 1, name.length, ...name]);
}

/** A manifest of `names`, each with three files of its own on `server`; `calculator`, when given, is the program of
 *  every circuit's witness calculator. */
export function siteManifest(
  server: Server,
  names: readonly string[],
  calculator?: Uint8Array,
): ProverManifest {
  const build = (name: string) => ({
    script: server.add(`${name}/prover.js`, bytes(`${name} script`)),
    helpers: [server.add(`${name}/helper.js`, bytes(`${name} helper`))],
    wasm: server.add(`${name}/prover_bg.wasm`, bytes(`${name} wasm`)),
  });
  return {
    format: PROVER_MANIFEST_FORMAT,
    worker: server.add("prover-worker.js", bytes("worker")),
    threads: build("threads"),
    single: build("single"),
    circuits: names.map((name) => ({
      name,
      publicWords: 3,
      calculator: server.add(
        `keys/${name}.wasm`,
        calculator === undefined
          ? bytes(`${name} calculator`)
          : labelled(calculator, name),
      ),
      vk: server.add(`keys/${name}.vk`, bytes(`${name} vk`)),
      bundle: server.add(`keys/${name}.bundle`, bytes(`${name} bundle`)),
    })),
  };
}
