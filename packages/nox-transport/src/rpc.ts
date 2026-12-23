import {
  FeeData,
  type JsonRpcPayload,
  JsonRpcProvider,
  type JsonRpcResult,
  Network,
} from "ethers";
import { RpcNodeError, TransportError } from "./errors.js";
import { askJson, host, type RoadFetch } from "./road.js";
import type { ServerWatch } from "./status.js";

/** A read's longest wait on one try: the worker gives a call up after 25 s. */
export const READ_TIMEOUT_MS = 26_000;

/** Calls one HTTP request carries at most; both default nodes take this many. */
export const BATCH = 10;

/**
 * Error codes by which a server says it cannot serve this call now: a machine of it that dropped old history (4444), a
 * spent allowance (-32005). Another of its machines, or a moment later, may answer.
 */
const NOT_NOW = new Set([4444, -32005]);

/** The tip a transaction of the visitor's account offers, whatever the server suggests: nodes suggest from 2 wei, which
 *  waits, to 1 gwei, which the visitor's test money cannot pay. */
export const LEAST_TIP_WEI = 10_000_000n;
export const MOST_TIP_WEI = 30_000_000n;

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
  #chain: Promise<void> | null = null;

  constructor(
    readonly url: string,
    readonly chainId: bigint,
    private readonly road: RoadFetch,
    private readonly watch: ServerWatch,
  ) {}

  /** The answer's `result`; an error answer rejects with the node's own `code` and `data`. */
  readonly request = async (
    method: string,
    params: readonly unknown[],
  ): Promise<unknown> => {
    const payload = { jsonrpc: "2.0", id: 1, method, params };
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
    if (calls.some((c) => c.method === "eth_sendRawTransaction")) {
      // Checked first, so a lost check cannot make a sent transaction look unsent.
      await this.#checkChain();
      return this.#post(payload, 1);
    }
    const [answer] = await Promise.all([
      this.#post(payload, 2),
      this.#checkChain(),
    ]);
    return answer;
  }

  async #post(body: unknown, tries: 1 | 2): Promise<unknown> {
    const answer = await askJson(
      this.road,
      this.url,
      { method: "POST", body, tries, timeoutMs: READ_TIMEOUT_MS, refusal },
      this.watch,
    );
    return answer.body;
  }

  #checkChain(): Promise<void> {
    this.#chain ??= this.#post(
      { jsonrpc: "2.0", id: 1, method: "eth_chainId", params: [] },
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

/**
 * An ethers provider whose every request leaves through an `RpcServer`; ethers' own connection code is never used. ethers
 * numbers its calls through the provider's life, which would let the server string a visitor's reads together, so each
 * request carries numbers of its own from 1.
 */
export class RoadProvider extends JsonRpcProvider {
  constructor(private readonly server: RpcServer) {
    super(server.url, Network.from(server.chainId), {
      staticNetwork: true,
      batchMaxCount: BATCH,
    });
    // An off-chain name lookup would leave by the page's own fetch, to an address the server picks.
    this.disableCcipRead = true;
  }

  /** What a signer on this provider pays: twice the base fee, and a tip within the bounds above. */
  override async getFeeData(): Promise<FeeData> {
    const data = await super.getFeeData();
    const { gasPrice, maxFeePerGas, maxPriorityFeePerGas: asked } = data;
    if (maxFeePerGas === null || asked === null) return data;
    const tip =
      asked < LEAST_TIP_WEI
        ? LEAST_TIP_WEI
        : asked > MOST_TIP_WEI
          ? MOST_TIP_WEI
          : asked;
    return new FeeData(gasPrice, maxFeePerGas - asked + tip, tip);
  }

  /** ethers types this as results only and reads an `error` entry all the same. */
  override async _send(
    payload: JsonRpcPayload | JsonRpcPayload[],
  ): Promise<JsonRpcResult[]> {
    const asked = Array.isArray(payload) ? payload : [payload];
    const sent = asked.map(({ method, params }, i) => ({
      jsonrpc: "2.0",
      id: i + 1,
      method,
      params,
    }));
    const answer = (await this.server.exchange(
      Array.isArray(payload) ? sent : sent[0],
    )) as JsonRpcResult | JsonRpcResult[];
    // One object for a whole batch is a refusal of all of it and names none of its calls.
    return Array.isArray(answer)
      ? answer.map((a) => ({ ...a, id: asked[a.id - 1]?.id ?? a.id }))
      : asked.map(({ id }) => ({ ...answer, id }));
  }
}
