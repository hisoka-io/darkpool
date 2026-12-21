import type { JsonRpc } from "@hisoka/wallet-runtime";
import { SEPOLIA_CHAIN_ID } from "./config.js";

const TIMEOUT_MS = 10_000;
/** While another server is left to ask, a silent one gets this long. */
const FIRST_TIMEOUT_MS = 4_000;

/** A server answered with an error: its `code` and `data` as sent. */
export class RpcError extends Error {
  constructor(
    readonly code: number,
    message: string,
    readonly data?: unknown,
  ) {
    super(message);
  }
}

async function ask(
  url: string,
  method: string,
  params: readonly unknown[],
  timeoutMs = TIMEOUT_MS,
): Promise<unknown> {
  const response = await fetch(url, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
    signal: AbortSignal.timeout(timeoutMs),
  });
  const answer = (await response.json()) as {
    result?: unknown;
    error?: { code: number; message: string; data?: unknown };
  };
  if (answer.error)
    throw new RpcError(
      answer.error.code,
      answer.error.message,
      answer.error.data,
    );
  if (answer.result === undefined)
    throw new Error(`HTTP ${response.status} with neither result nor error`);
  return answer.result;
}

/** What an EVM node says when the call itself reverts; any other error is the server's own trouble. */
export const isRevert = (cause: unknown): boolean =>
  cause instanceof RpcError &&
  (cause.code === 3 ||
    (typeof cause.data === "string" && /^0x[0-9a-f]*$/i.test(cause.data)) ||
    /revert/i.test(cause.message));

/** A server whose newest block is older than this has fallen behind; the chain makes one every 12 seconds. */
const OLD_BLOCK_S = 120;

function refuseOldBlock(
  url: string,
  params: readonly unknown[],
  answer: unknown,
) {
  const { timestamp } = (answer ?? {}) as { timestamp?: string };
  if (params[0] !== "latest" || timestamp === undefined) return;
  const age = Math.round(Date.now() / 1000 - Number(timestamp));
  if (age > OLD_BLOCK_S)
    throw new Error(`${new URL(url).host} is ${age} seconds behind`);
}

/** Asks the servers until one answers or reports a revert, starting with the one that answered last. */
export function rpcOver(urls: readonly string[]): JsonRpc {
  let first = 0;
  return async (method, params) => {
    const start = first;
    for (let i = 0; ; i++) {
      const at = (start + i) % urls.length;
      const last = i === urls.length - 1;
      try {
        const answer = await ask(
          urls[at]!,
          method,
          params,
          last ? TIMEOUT_MS : FIRST_TIMEOUT_MS,
        );
        if (method === "eth_getBlockByNumber")
          refuseOldBlock(urls[at]!, params, answer);
        first = at;
        return answer;
      } catch (cause) {
        if (last || isRevert(cause)) throw cause;
      }
    }
  };
}

/**
 * A node's words for a transaction it will not take. Any other error leaves the matter open: a node may take one and
 * then answer that the request timed out.
 */
const NOT_TAKEN =
  /nonce too low|underpriced|insufficient funds|upfront|below|fee too low|gas limit|intrinsic ?gas|invalid (sender|signature)|too large|oversized/i;
const refusedIt = (cause: unknown): boolean =>
  cause instanceof RpcError && NOT_TAKEN.test(cause.message);

/**
 * Hands a signed transaction to every server and goes on once one took it. Rejects only when each of them refused it in
 * clear words, so a transaction that may be out is never taken for one that is not.
 */
export async function broadcast(
  urls: readonly string[],
  raw: string,
): Promise<void> {
  const send = async (url: string) => {
    try {
      await ask(url, "eth_sendRawTransaction", [raw]);
    } catch (cause) {
      const known = /already known|known transaction|already imported/i;
      if (!(cause instanceof RpcError && known.test(cause.message)))
        throw cause;
    }
  };
  await Promise.any(urls.map(send)).catch(({ errors }: AggregateError) => {
    if (errors.every(refusedIt)) throw errors[0];
  });
}

/**
 * Refuses to go on when a server serves another chain or has no pool, or when none can be reached. One that is silent now
 * may be back in a minute, so it does not keep the service down.
 */
export async function assertSepolia(
  urls: readonly string[],
  pool: string,
): Promise<void> {
  let proven = 0;
  for (const url of urls) {
    let id: bigint;
    let code: unknown;
    try {
      id = BigInt((await ask(url, "eth_chainId", [])) as string);
      code = await ask(url, "eth_getCode", [pool, "latest"]);
    } catch {
      continue;
    }
    const { host } = new URL(url);
    if (id !== SEPOLIA_CHAIN_ID)
      throw new Error(
        `${host} serves chain ${id}; this relayer runs on ${SEPOLIA_CHAIN_ID} only`,
      );
    if (code === "0x")
      throw new Error(`${host} has no contract at the pool address`);
    proven++;
  }
  if (proven === 0)
    throw new Error(
      `no RPC server answers: ${urls.map((url) => new URL(url).host).join(", ")}`,
    );
}
