import type { JsonRpc } from "@hisoka/wallet-runtime";
import type { JsonRpcProvider } from "ethers";
import { TransportError } from "./errors.js";
import { RelayerClient, type RelayerClock } from "./relayer.js";
import type { RoadFetch } from "./road.js";
import { RoadProvider, RpcServer } from "./rpc.js";
import {
  NO_ENTRY_MS,
  type ServerState,
  ServerWatch,
  StatusFeed,
  type TransportStatus,
} from "./status.js";
import { startWorker, type WorkerConfig } from "./worker.js";

export const SEPOLIA_CHAIN_ID = 11_155_111n;

export interface TransportOptions {
  /** `nox`: every request leaves through the mixnet. `direct`: the same requests leave from the page. */
  readonly mode: "nox" | "direct";
  /** The relayer's origin, or `null` when the visitor's own wallet sends its spends. */
  readonly relayerUrl: string | null;
  readonly rpcUrls: readonly string[];
  readonly chainId?: bigint;
  /** Where the page serves the worker file; needed only in `nox` mode. */
  readonly workerUrl?: string;
  readonly worker?: WorkerConfig;
}

export interface Transport {
  readonly mode: "nox" | "direct";
  /** One provider per RPC URL, in order. The transport never moves a request from one to another. */
  readonly providers: readonly JsonRpcProvider[];
  /**
   * The first URL on connections of its own, for whatever names the visitor's public account: its balance, its signer.
   * Kept apart from `providers`, so the server cannot tie that account to the pool reads.
   */
  readonly account: JsonRpcProvider;
  /** Raw JSON-RPC to the first URL. A node's error keeps its `code` and `data`. */
  readonly rpc: JsonRpc;
  /** The relayer as the wallet's submitter, with test money and status; `null` without a relayer URL. */
  readonly relayer: RelayerClient | null;
  /** A `fetch` for private lookups, on connections of its own. */
  readonly fetch: typeof fetch;
  /** Settles when requests can leave. It stays pending while no entry node answers: watch the status feed. */
  readonly ready: Promise<void>;
  readonly status: TransportStatus;
  subscribe(listener: (status: TransportStatus) => void): () => void;
  close(): void;
}

/** What the transport asks of the anon-rpc harness. */
export interface MixWorker {
  readonly ready: Promise<void>;
  readonly fetch: (
    input: string | URL | Request,
    init?: RequestInit & { anonOptions?: { isolationKey: string } },
  ) => Promise<Response>;
  /** The next log entry; rejects once the worker has failed or is closed. */
  acceptLog(): Promise<unknown>;
  close(): void;
}

export interface TransportDeps {
  readonly startWorker: (url: string, config: WorkerConfig) => MixWorker;
  readonly pageFetch: RoadFetch;
  readonly clock: RelayerClock;
}

/** Requests of different kinds use connections of their own, so an exit node cannot tie one kind to another. */
type Lane = "reads" | "lookups" | "spends" | "account";

/** A worker closed as it starts goes on starting, so it is closed again until it has surely started. */
const CLOSE_AGAIN_MS = 100;
const START_LIMIT_MS = 60_000;

export function createTransport(
  options: TransportOptions,
  deps: TransportDeps,
): Transport {
  const { mode, relayerUrl, rpcUrls } = options;
  if (rpcUrls.length === 0) throw new Error("rpcUrls names no server");
  const feed = new StatusFeed({
    mode,
    network: mode === "nox" ? "connecting" : "direct",
    rpc: rpcUrls.map(() => "unknown"),
    relayer: relayerUrl === null ? "none" : "unknown",
    spend: "idle",
  });

  // The page's own fetch is reachable from the direct branch alone, so nothing can fall back to it when nox is on.
  let closed = false;
  let lane: (name: Lane) => RoadFetch;
  let ready: Promise<void>;
  let stop = () => {};
  if (mode === "nox") {
    const worker = deps.startWorker(
      options.workerUrl ?? "/anon-rpc-worker.js",
      options.worker ?? {},
    );
    const alarm = setTimeout(
      () => feed.set({ network: "no-entry" }),
      NO_ENTRY_MS,
    );
    let started = false;
    stop = () => {
      clearTimeout(alarm);
      worker.close();
      if (started) return;
      const again = setInterval(() => worker.close(), CLOSE_AGAIN_MS);
      setTimeout(() => clearInterval(again), START_LIMIT_MS);
    };
    lane = (name) => (input, init) =>
      worker.fetch(input, { ...init, anonOptions: { isolationKey: name } });
    ready = worker.ready.then(
      () => {
        started = true;
        clearTimeout(alarm);
        feed.set({ network: "ready" });
      },
      (cause: unknown) => {
        clearTimeout(alarm);
        feed.set({ network: "failed" });
        throw cause;
      },
    );
    // The harness says nothing when a running worker dies, except that its log ends.
    void (async () => {
      for (;;) await worker.acceptLog();
    })().catch(() => feed.set({ network: "failed" }));
    ready.catch(() => undefined);
  } else {
    lane = () => deps.pageFetch;
    ready = Promise.resolve();
  }
  const road =
    (name: Lane): RoadFetch =>
    async (input, init) => {
      if (closed) throw new TransportError("closed", "the transport is closed");
      return lane(name)(input, init);
    };

  const roadOpen = () => ["ready", "direct"].includes(feed.now.network);
  const chainId = options.chainId ?? SEPOLIA_CHAIN_ID;
  const watches = rpcUrls.map(
    (_, i) => new ServerWatch((state) => feed.rpc(i, state), roadOpen),
  );
  const servers = rpcUrls.map(
    (url, i) => new RpcServer(url, chainId, road("reads"), watches[i]!),
  );
  const providers = servers.map((server) => new RoadProvider(server));
  const account = new RoadProvider(
    new RpcServer(rpcUrls[0]!, chainId, road("account"), watches[0]!),
  );
  let paused = false;
  let relayerState: ServerState = "unknown";
  const showRelayer = () =>
    feed.set({
      relayer:
        paused && relayerState !== "unreachable" ? "paused" : relayerState,
    });
  const relayer =
    relayerUrl === null
      ? null
      : new RelayerClient({
          url: relayerUrl.replace(/\/+$/, ""),
          spends: road("spends"),
          account: road("account"),
          watch: new ServerWatch((state) => {
            relayerState = state;
            showRelayer();
          }, roadOpen),
          roadOpen,
          paused: (now) => {
            paused = now;
            showRelayer();
          },
          spend: (state) => feed.set({ spend: state }),
          clock: deps.clock,
        });

  return {
    mode,
    providers,
    account,
    rpc: servers[0]!.request,
    relayer,
    fetch: road("lookups") as typeof fetch,
    ready,
    get status() {
      return feed.now;
    },
    subscribe: (listener) => feed.subscribe(listener),
    close() {
      if (closed) return;
      closed = true;
      stop();
      for (const provider of [...providers, account]) provider.destroy();
      feed.set({ network: "closed", spend: "idle" });
    },
  };
}

/** Opens the road the wallet's requests leave by. Closing it and opening the other mode is how a page switches. */
export function openTransport(options: TransportOptions): Transport {
  const { mode, relayerUrl, rpcUrls } = options;
  for (const url of [
    ...rpcUrls,
    ...(relayerUrl === null ? [] : [relayerUrl]),
  ]) {
    const { protocol, port } = new URL(url);
    // Exits open sealed tunnels to port 443 and to nothing else.
    if (mode === "nox" && (protocol !== "https:" || port !== ""))
      throw new Error(`${url} is not an https address on port 443`);
  }
  return createTransport(options, {
    startWorker: (url, config) =>
      startWorker(new URL(url, location.href).href, config) as MixWorker,
    pageFetch: (input, init) => globalThis.fetch(input, init),
    clock: {
      now: () => Date.now(),
      sleep: (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
    },
  });
}
