import type { JsonRpc } from "@hisoka/wallet-runtime";
import type { JsonRpcProvider } from "ethers";
import { TransportError } from "./errors.js";
import { MixRoad, type MixWorker } from "./mixnet.js";
import { RelayerClient, type RelayerClock } from "./relayer.js";
import type { RoadFetch } from "./road.js";
import { RoadProvider, RpcServer } from "./rpc.js";
import {
  type ServerState,
  ServerWatch,
  StatusFeed,
  type TransportStatus,
} from "./status.js";
import {
  onWebKit,
  OPEN_TIMEOUT_MS,
  startWorker,
  type WorkerConfig,
} from "./worker.js";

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
  /** Where the page serves `frame/mixnet-frame.html`, which Safari's engine needs; `/mixnet-frame.html` unless set. */
  readonly frameUrl?: string;
  readonly worker?: WorkerConfig;
}

export interface Transport {
  readonly mode: "nox" | "direct";
  readonly chainId: bigint;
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

export interface TransportDeps {
  readonly startWorker: (url: string, config: WorkerConfig) => MixWorker;
  readonly pageFetch: RoadFetch;
  readonly clock: RelayerClock;
}

/** Requests of different kinds use connections of their own, so an exit node cannot tie one kind to another. */
type Lane = "reads" | "lookups" | "spends" | "account";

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
    const mixnet = new MixRoad(
      deps.startWorker,
      options.workerUrl ?? "/anon-rpc-worker.js",
      { tlsOpenTimeoutMs: OPEN_TIMEOUT_MS, ...options.worker },
      (network) => feed.set({ network }),
    );
    lane = (name) => (input, init) =>
      mixnet.fetch(input, { ...init, anonOptions: { isolationKey: name } });
    ready = mixnet.ready;
    stop = () => mixnet.close();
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
  /** Whether requests can leave, once the network has stopped connecting. */
  const roadSettled = () =>
    new Promise<boolean>((resolve) => {
      const leave = feed.subscribe(({ network }) => {
        if (network === "connecting") return;
        queueMicrotask(() => leave());
        resolve(roadOpen());
      });
    });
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
          roadSettled,
          paused: (now) => {
            paused = now;
            showRelayer();
          },
          spend: (state) => feed.set({ spend: state }),
          clock: deps.clock,
        });

  return {
    mode,
    chainId,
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
      startWorker(
        new URL(url, location.href).href,
        config,
        onWebKit(navigator.userAgent)
          ? new URL(options.frameUrl ?? "/mixnet-frame.html", location.href)
              .href
          : undefined,
      ) as MixWorker,
    pageFetch: (input, init) => globalThis.fetch(input, init),
    clock: {
      now: () => Date.now(),
      sleep: (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
    },
  });
}
