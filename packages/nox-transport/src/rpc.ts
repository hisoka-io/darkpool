import {
  type JsonRpcPayload,
  JsonRpcProvider,
  type JsonRpcResult,
  Network,
} from "ethers";
import { RpcNodeError, TransportError } from "./errors.js";
import { askJson, host, type RoadFetch } from "./road.js";
import type { ServerState } from "./status.js";

/** A read's longest wait on one try: the worker gives a call up after 25 s. */
export const READ_TIMEOUT_MS = 26_000;

/** Calls one HTTP request carries at most; both default nodes take this many. */
const BATCH = 10;

/**
 * Error codes by which a server says it cannot serve this call now: a machine of it that dropped old history (4444), a
 * spent allowance (-32005). Another of its machines, or a moment later, may answer.
 */
const NOT_NOW = new Set([4444, -32005]);

/** Codes that speak of the call itself; an answer with revert data does too. Any other error is the server's own. */
const ABOUT_THE_CALL = new Set([3, -32600, -32601, -32602]);

function refusal(body: unknown): "later" | "no" | null {
  let worst: "no" | null = null;
  for (const answer of (Array.isArray(body) ? body : [body]) as RpcAnswer[]) {
    const error = answer?.error;
    if (error === undefined || error === null) continue;
    const code = Number(error.code);
    if (NOT_NOW.has(code)) return "later";
    const aboutTheCall =
      ABOUT_THE_CALL.has(code) ||
      typeof error.data === "string" ||
      /revert/i.test(String(error.message));
    if (!aboutTheCall) worst = "no";
  }
  return worst;
}

interface RpcAnswer {
  readonly result?: unknown;
  readonly error?: {
    readonly code?: unknown;
    readonly message?: unknown;
    readonly data?: unknown;
  } | null;
}

const nodeError = (error: NonNullable<RpcAnswer["error"]>) =>
  new RpcNodeError(Number(error.code), String(error.message), error.data);

/** One RPC server at the end of one road. */
export class RpcServer {
  #nextId = 1;
  #chain: Promise<void> | null = null;

  constructor(
    readonly url: string,
    readonly chainId: bigint,
    private readonly road: RoadFetch,
    private readonly report: (state: ServerState) => void,
  ) {}

  /** The answer's `result`; an error answer rejects with the node's own `code` and `data`. */
  readonly request = async (
    method: string,
    params: readonly unknown[],
  ): Promise<unknown> => {
    const payload = { jsonrpc: "2.0", id: this.#nextId++, method, params };
    const answer = await this.exchange(payload);
    const { result, error } = answer as RpcAnswer;
    if (error !== undefined && error !== null) throw nodeError(error);
    if (result === undefined)
      throw new TransportError(
        "bad-answer",
        `${host(this.url)} answered ${method} with neither a result nor an error`,
      );
    return result;
  };

  /** Posts a payload or a batch. The first use also checks that the server serves the expected chain. */
  async exchange(payload: unknown): Promise<unknown> {
    const calls = (Array.isArray(payload) ? payload : [payload]) as {
      method: string;
    }[];
    const sends = calls.some((c) => c.method === "eth_sendRawTransaction");
    const [answer] = await Promise.all([
      this.#post(payload, sends ? 1 : 2),
      this.#checkChain(),
    ]);
    return answer;
  }

  async #post(body: unknown, tries: 1 | 2): Promise<unknown> {
    const answer = await askJson(
      this.road,
      this.url,
      { method: "POST", body, tries, timeoutMs: READ_TIMEOUT_MS, refusal },
      this.report,
    );
    return answer.body;
  }

  #checkChain(): Promise<void> {
    this.#chain ??= this.#post(
      { jsonrpc: "2.0", id: 0, method: "eth_chainId", params: [] },
      2,
    )
      .then((answer) => {
        const { result, error } = answer as RpcAnswer;
        if (error !== undefined && error !== null) throw nodeError(error);
        if (typeof result !== "string" || BigInt(result) !== this.chainId)
          throw new TransportError(
            "wrong-chain",
            `${host(this.url)} serves chain ${String(result)}, expected ${this.chainId}`,
          );
      })
      .catch((cause: unknown) => {
        this.#chain = null;
        throw cause;
      });
    return this.#chain;
  }
}

/** An ethers provider whose every request leaves through an `RpcServer`; ethers' own connection code is never used. */
export class RoadProvider extends JsonRpcProvider {
  constructor(private readonly server: RpcServer) {
    super(server.url, Network.from(server.chainId), {
      staticNetwork: true,
      batchMaxCount: BATCH,
    });
  }

  /** ethers types this as results only and reads an `error` entry all the same. */
  override async _send(
    payload: JsonRpcPayload | JsonRpcPayload[],
  ): Promise<JsonRpcResult[]> {
    const answer = await this.server.exchange(payload);
    if (Array.isArray(answer)) return answer as JsonRpcResult[];
    if (!Array.isArray(payload)) return [answer as JsonRpcResult];
    // A node may refuse a whole batch with one error object, which names none of the batch's ids.
    const { error } = answer as { error?: unknown };
    return payload.map(({ id }) => ({ id, error }) as unknown as JsonRpcResult);
  }
}
