import type { JsonRpc } from "@hisoka/wallet-runtime";
import type { JsonRpcProvider } from "ethers";
import { TransportError } from "./errors.js";
import { RelayerClient, type RelayerClock } from "./relayer.js";
import type { RoadFetch } from "./road.js";
import { RoadProvider, RpcServer } from "./rpc.js";
import { NO_ENTRY_MS, StatusFeed, type TransportStatus } from "./status.js";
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
  close(): void;
}

export interface TransportDeps {
  readonly startWorker: (url: string, config: WorkerConfig) => MixWorker;
  readonly pageFetch: RoadFetch;
  readonly clock: RelayerClock;
}

/** Requests of different kinds use connections of their own, so an exit node cannot tie one kind to another. */
type Lane = "reads" | "lookups" | "spends" | "money";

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
    stop = () => {
      clearTimeout(alarm);
      worker.close();
    };
    lane = (name) => (input, init) =>
      worker.fetch(input, { ...init, anonOptions: { isolationKey: name } });
    ready = worker.ready.then(
      () => {
        clearTimeout(alarm);
        feed.set({ network: "ready" });
      },
      (cause: unknown) => {
        clearTimeout(alarm);
        feed.set({ network: "failed" });
        throw cause;
      },
    );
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

  const servers = rpcUrls.map(
    (url, i) =>
      new RpcServer(
        url,
        options.chainId ?? SEPOLIA_CHAIN_ID,
        road("reads"),
        (state) => feed.rpc(i, state),
      ),
  );
  const providers = servers.map((server) => new RoadProvider(server));
  const relayer =
    relayerUrl === null
      ? null
      : new RelayerClient({
          url: relayerUrl.replace(/\/+$/, ""),
          spends: road("spends"),
          money: road("money"),
          report: (state) => feed.set({ relayer: state }),
          spend: (state) => feed.set({ spend: state }),
          clock: deps.clock,
        });

  return {
    mode,
    providers,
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
      feed.set({ network: "closed", spend: "idle" });
      closed = true;
      for (const provider of providers) provider.destroy();
      stop();
    },
  };
}

/** Opens the road the wallet's requests leave by. Closing it and opening the other mode is how a page switches. */
export function openTransport(options: TransportOptions): Transport {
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
