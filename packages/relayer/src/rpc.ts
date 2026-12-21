import type { JsonRpc } from "@hisoka/wallet-runtime";
import { SEPOLIA_CHAIN_ID } from "./config.js";

const TIMEOUT_MS = 10_000;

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
): Promise<unknown> {
  const response = await fetch(url, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
    signal: AbortSignal.timeout(TIMEOUT_MS),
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
    typeof cause.data === "string" ||
    /revert/i.test(cause.message));

/** Asks the servers in order until one answers or reports a revert. */
export function rpcOver(urls: readonly string[]): JsonRpc {
  return async (method, params) => {
    let last: unknown;
    for (const url of urls) {
      try {
        return await ask(url, method, params);
      } catch (cause) {
        if (isRevert(cause)) throw cause;
        last = cause;
      }
    }
    throw last;
  };
}

/** Hands a signed transaction to every server. Rejects only when each of them refused it in so many words. */
export async function broadcast(
  urls: readonly string[],
  raw: string,
): Promise<void> {
  const answers = await Promise.allSettled(
    urls.map((url) => ask(url, "eth_sendRawTransaction", [raw])),
  );
  const refusals = answers.flatMap((a) =>
    a.status === "rejected" &&
    a.reason instanceof RpcError &&
    !/already known|known transaction|already imported/i.test(a.reason.message)
      ? [a.reason]
      : [],
  );
  if (refusals.length === answers.length) throw refusals[0];
}

/** Refuses to go on unless every server serves Sepolia and the pool is there. */
export async function assertSepolia(
  urls: readonly string[],
  pool: string,
): Promise<void> {
  for (const url of urls) {
    const id = BigInt((await ask(url, "eth_chainId", [])) as string);
    if (id !== SEPOLIA_CHAIN_ID)
      throw new Error(
        `${new URL(url).host} serves chain ${id}; this relayer runs on ${SEPOLIA_CHAIN_ID} only`,
      );
    if ((await ask(url, "eth_getCode", [pool, "latest"])) === "0x")
      throw new Error(
        `${new URL(url).host} has no contract at the pool address`,
      );
  }
}
