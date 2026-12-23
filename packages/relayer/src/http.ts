import { createServer, type IncomingMessage, type Server } from "node:http";
import { Refusal } from "./refusal.js";
import type { Relayer, RelayerInfo } from "./relayer.js";

/** Far above the largest of the five calls. */
const MAX_BODY = 64 * 1024;

/** Slow or idle connections are closed, so a caller cannot hold the service's memory by sending nothing. */
const LIMITS = {
  requestTimeout: 20_000,
  headersTimeout: 5_000,
  connectionsCheckingInterval: 1_000,
};
const MAX_CONNECTIONS = 512;

const HEADERS = {
  "content-type": "application/json",
  "cache-control": "no-store",
  "access-control-allow-origin": "*",
  "access-control-allow-methods": "GET, POST",
  "access-control-allow-headers": "content-type",
  "access-control-max-age": "86400",
  "cross-origin-resource-policy": "cross-origin",
};

async function readBody(request: IncomingMessage): Promise<unknown> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of request as AsyncIterable<Buffer>) {
    size += chunk.length;
    if (size > MAX_BODY)
      throw new Refusal(
        "too-large",
        `a request holds at most ${MAX_BODY} bytes`,
        413,
      );
    chunks.push(chunk);
  }
  try {
    return JSON.parse(Buffer.concat(chunks).toString("utf8"));
  } catch {
    throw new Refusal("bad-json", "the body is not JSON", 400);
  }
}

/** Four reads of the chain make one answer, so callers within a second share it. */
const INFO_MS = 1_000;

function sharedInfo(relayer: Relayer): () => Promise<RelayerInfo> {
  let last: { at: number; answer: Promise<RelayerInfo> } | null = null;
  return () => {
    if (last === null || performance.now() - last.at > INFO_MS) {
      const answer = relayer.info();
      last = { at: performance.now(), answer };
      answer.catch(() => (last = null));
    }
    return last.answer;
  };
}

async function route(
  relayer: Relayer,
  info: () => Promise<RelayerInfo>,
  request: IncomingMessage,
): Promise<unknown> {
  const path = (request.url ?? "").split("?")[0]!;
  const status = /^\/v1\/status\/(0x[0-9a-fA-F]{64})$/.exec(path);
  switch (`${request.method} ${status ? "/v1/status" : path}`) {
    case "GET /v1/info":
      return info();
    case "GET /v1/status":
      return relayer.status(status![1]!);
    case "POST /v1/submit":
      return { txHash: await relayer.submit(await readBody(request)) };
    case "POST /v1/drip":
      return { txHashes: await relayer.drip(await readBody(request)) };
    default:
      throw new Refusal("no-such-path", "see /v1/info", 404);
  }
}

export function serve(relayer: Relayer): Server {
  const info = sharedInfo(relayer);
  const server = createServer(LIMITS, (request, response) => {
    if (request.method === "OPTIONS") {
      response.writeHead(204, HEADERS).end();
      return;
    }
    route(relayer, info, request)
      .then(
        (body) => ({ status: 200, body }),
        (cause: unknown) =>
          cause instanceof Refusal
            ? {
                status: cause.httpStatus,
                body: { error: cause.error, detail: cause.detail },
              }
            : {
                status: 503,
                body: {
                  error: "trouble",
                  detail: "the relayer could not reach the chain",
                },
              },
      )
      .then(({ status, body }) => {
        // The rest of a body over the cap is never read, so its connection cannot carry another request.
        if (status === 413) response.setHeader("connection", "close");
        response.writeHead(status, HEADERS).end(JSON.stringify(body));
      });
  });
  server.maxConnections = MAX_CONNECTIONS;
  return server;
}
