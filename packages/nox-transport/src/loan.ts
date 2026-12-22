import type {
  PoolCall,
  SubmissionContext,
  SubmissionOutcome,
  SubmitterPort,
} from "@hisoka/wallet-runtime";
import {
  type JsonRpcPayload,
  JsonRpcProvider,
  type JsonRpcResult,
  Network,
} from "ethers";
import { TransportError, type TransportErrorCode } from "./errors.js";
import { BATCH } from "./rpc.js";
import type { Transport } from "./transport.js";

/** One end of the channel between a page and its worker. */
export interface LoanPort {
  postMessage(message: unknown): void;
  addEventListener(
    type: "message",
    listener: (event: { readonly data: unknown }) => void,
  ): void;
}

/** Marks these messages, so the wallet's own can use the same channel. */
const MARK = "nox-transport";

type Question =
  | { readonly name: "facts" }
  | {
      readonly name: "rpc";
      readonly node: number;
      readonly payload: JsonRpcPayload | JsonRpcPayload[];
    }
  | { readonly name: "submit"; readonly call: PoolCall }
  | {
      readonly name: "fetch";
      readonly url: string;
      readonly init: {
        readonly method: string;
        readonly headers: [string, string][];
        readonly body: ArrayBuffer | null;
        readonly redirect: RequestRedirect;
      };
    };
type Message = { readonly to: typeof MARK } & (
  | { readonly ask: number; readonly question: Question }
  | { readonly stop: number }
  | { readonly reply: number; readonly value: unknown }
  | { readonly reply: number; readonly error: WireError }
);

interface Facts {
  readonly chainId: bigint;
  readonly urls: readonly string[];
  readonly relayer: boolean;
}
interface Answer {
  readonly status: number;
  readonly headers: [string, string][];
  readonly body: ArrayBuffer;
}
interface WireError {
  readonly message: string;
  /** Set when the transport itself failed. */
  readonly code?: TransportErrorCode;
  readonly httpStatus?: number;
}

const NO_CONTEXT: SubmissionContext = {
  planId: "",
  nullifiers: [],
  commitments: [],
};
const NO_RELAYER: SubmissionOutcome = {
  status: "not-sent",
  stage: "network",
  detail: "the page's transport has no relayer",
};

const read = (data: unknown): Message | null =>
  (data as Partial<Message> | null)?.to === MARK ? (data as Message) : null;

/**
 * Lets the wallet in `worker` use the page's transport. The transport itself needs a page: a worker has neither frames nor
 * WebRTC. `current` is asked at each request, so a page flips the switch by closing one transport and handing over the
 * next, and the wallet stays open.
 */
export function lendTransport(
  worker: LoanPort,
  current: () => Transport,
): void {
  const stops = new Map<number, AbortController>();
  const answer = async (
    question: Question,
    signal: AbortSignal,
  ): Promise<unknown> => {
    const transport = current();
    switch (question.name) {
      case "facts":
        return {
          chainId: transport.chainId,
          urls: transport.providers.map((p) => p._getConnection().url),
          relayer: transport.relayer !== null,
        } satisfies Facts;
      case "rpc":
        return transport.providers[question.node]!._send(question.payload);
      case "submit":
        // The relayer needs the call alone; the wallet's own context stays in its worker.
        return (
          transport.relayer?.submit(question.call, NO_CONTEXT) ?? NO_RELAYER
        );
      case "fetch": {
        const response = await transport.fetch(question.url, {
          ...question.init,
          signal,
        });
        return {
          status: response.status,
          headers: [...response.headers],
          body: await response.arrayBuffer(),
        } satisfies Answer;
      }
    }
  };
  worker.addEventListener("message", ({ data }) => {
    const message = read(data);
    if (message === null) return;
    if ("stop" in message) stops.get(message.stop)?.abort();
    if (!("ask" in message)) return;
    const { ask, question } = message;
    const stop = new AbortController();
    stops.set(ask, stop);
    void answer(question, stop.signal)
      .then(
        (value) => ({ to: MARK, reply: ask, value }),
        (cause: unknown) => ({ to: MARK, reply: ask, error: toWire(cause) }),
      )
      .then((reply) => {
        stops.delete(ask);
        worker.postMessage(reply);
      });
  });
}

function toWire(cause: unknown): WireError {
  const message = cause instanceof Error ? cause.message : String(cause);
  return cause instanceof TransportError
    ? {
        message,
        code: cause.code,
        ...(cause.httpStatus === undefined
          ? {}
          : { httpStatus: cause.httpStatus }),
      }
    : { message };
}

/** What the wallet's worker takes from the page's transport. */
export interface BorrowedTransport {
  /** The page's RPC servers, first and spare, for `openBrowserWallet`. */
  readonly nodes: [JsonRpcProvider, JsonRpcProvider?];
  /** The page's relayer; absent when its transport has none. */
  readonly submitter?: SubmitterPort;
  /** A `fetch` for private lookups. */
  readonly fetch: typeof fetch;
}

/** Called in the wallet's worker, with the worker's own scope: the page's transport, as `lendTransport` lends it. */
export async function borrowTransport(
  page: LoanPort,
): Promise<BorrowedTransport> {
  const open = new Map<
    number,
    { resolve(value: unknown): void; reject(cause: Error): void }
  >();
  let next = 0;
  page.addEventListener("message", ({ data }) => {
    const message = read(data);
    if (message === null || !("reply" in message)) return;
    const waiting = open.get(message.reply);
    open.delete(message.reply);
    if (!("error" in message)) return waiting?.resolve(message.value);
    const { code, message: words, httpStatus } = message.error;
    waiting?.reject(
      code === undefined
        ? new Error(words)
        : new TransportError(code, words, httpStatus),
    );
  });
  const ask = <T>(question: Question, signal?: AbortSignal | null) =>
    new Promise<T>((resolve, reject) => {
      const id = next++;
      if (signal?.aborted) return reject(signal.reason as Error);
      signal?.addEventListener(
        "abort",
        () => {
          if (!open.delete(id)) return;
          page.postMessage({ to: MARK, stop: id });
          reject(signal.reason as Error);
        },
        { once: true },
      );
      open.set(id, { resolve: (value) => resolve(value as T), reject });
      page.postMessage({ to: MARK, ask: id, question });
    });

  const { chainId, urls, relayer } = await ask<Facts>({ name: "facts" });
  const chain = Network.from(chainId);
  const [first, spare] = urls.map(
    (url, node) =>
      new BorrowedProvider(url, chain, (payload) =>
        ask({ name: "rpc", node, payload }),
      ),
  );
  return {
    nodes: spare === undefined ? [first!] : [first!, spare],
    ...(relayer
      ? {
          submitter: {
            sender: "relayer",
            submit: ({ to, data }) =>
              ask({ name: "submit", call: { to, data } }),
          },
        }
      : {}),
    fetch: async (input, init) => {
      const request = new Request(input, init);
      const { method, url, headers, redirect } = request;
      // By method: Firefox has no `Request.body`.
      const body =
        method === "GET" || method === "HEAD"
          ? null
          : await request.arrayBuffer();
      const answer = await ask<Answer>(
        {
          name: "fetch",
          url,
          init: { method, headers: [...headers], body, redirect },
        },
        init?.signal,
      );
      const { status } = answer;
      return new Response(answer.body.byteLength === 0 ? null : answer.body, {
        status,
        headers: answer.headers,
      });
    },
  };
}

/** The page's provider, seen from the worker: every request goes back to the page. */
class BorrowedProvider extends JsonRpcProvider {
  constructor(
    url: string,
    chain: Network,
    private readonly ask: (
      payload: JsonRpcPayload | JsonRpcPayload[],
    ) => Promise<JsonRpcResult[]>,
  ) {
    super(url, chain, { staticNetwork: chain, batchMaxCount: BATCH });
    this.disableCcipRead = true;
  }

  override _send(
    payload: JsonRpcPayload | JsonRpcPayload[],
  ): Promise<JsonRpcResult[]> {
    return this.ask(payload);
  }
}
