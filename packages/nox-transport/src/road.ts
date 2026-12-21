import { TransportError } from "./errors.js";
import { SLOW_MS, type ServerState } from "./status.js";

/** A `fetch` that leaves by one road only. */
export type RoadFetch = (
  input: string | URL | Request,
  init?: RequestInit,
) => Promise<Response>;

export interface JsonRequest {
  readonly method: "GET" | "POST";
  readonly body?: unknown;
  /** Times the request may leave. A spend gets 1. */
  readonly tries: 1 | 2;
  readonly timeoutMs: number;
  /** Reads a refusal a server puts in its answer's body: `later` when another try may do better, `no` when not. */
  readonly refusal?: (body: unknown) => "later" | "no" | null;
}

export interface JsonAnswer {
  readonly status: number;
  readonly body: unknown;
}

/** HTTP statuses that say "not now". */
const RETRY_LATER = new Set([408, 425, 429, 500, 502, 503, 504]);

/**
 * Sends one JSON request by `road`, and once more when `tries` allows it and the first got no answer or a "not now". An
 * answer with a JSON body is returned whatever its HTTP status, so the caller reads the server's own words.
 */
export async function askJson(
  road: RoadFetch,
  url: string,
  request: JsonRequest,
  report: (state: ServerState) => void,
): Promise<JsonAnswer> {
  for (let left = request.tries - 1; ; left--) {
    const slow = setTimeout(() => report("slow"), SLOW_MS);
    let answer: JsonAnswer;
    try {
      answer = await exchange(road, url, request);
    } catch (cause) {
      if (cause instanceof TransportError && cause.code === "closed")
        throw cause;
      report("unreachable");
      if (left > 0) continue;
      throw cause;
    } finally {
      clearTimeout(slow);
    }
    const refusal = request.refusal?.(answer.body) ?? null;
    const later = RETRY_LATER.has(answer.status) || refusal === "later";
    report(
      later || refusal === "no" || answer.status === 403 ? "refusing" : "ok",
    );
    if (later && left > 0) continue;
    if (answer.body === undefined)
      throw new TransportError(
        answer.status >= 400 ? "refused" : "bad-answer",
        `${host(url)} answered HTTP ${answer.status} without a JSON body`,
        answer.status,
      );
    return answer;
  }
}

export function host(url: string): string {
  return new URL(url).host;
}

async function exchange(
  road: RoadFetch,
  url: string,
  request: JsonRequest,
): Promise<JsonAnswer> {
  let response: Response;
  let text: string;
  try {
    response = await road(url, {
      method: request.method,
      ...(request.body === undefined
        ? {}
        : {
            headers: { "content-type": "application/json" },
            body: JSON.stringify(request.body),
          }),
      credentials: "omit",
      referrerPolicy: "no-referrer",
      signal: AbortSignal.timeout(request.timeoutMs),
    });
    text = await response.text();
  } catch (cause) {
    if (cause instanceof TransportError) throw cause;
    const code = failureCode(cause);
    throw new TransportError(
      code,
      `${host(url)} ${code === "no-answer" ? `gave no answer within ${request.timeoutMs} ms` : `could not be reached: ${words(cause)}`}`,
      undefined,
      { cause },
    );
  }
  try {
    return { status: response.status, body: JSON.parse(text) as unknown };
  } catch {
    return { status: response.status, body: undefined };
  }
}

function failureCode(cause: unknown): "no-answer" | "unreachable" {
  const { name, code } = (cause ?? {}) as { name?: unknown; code?: unknown };
  return name === "TimeoutError" || code === "timeout" || code === "cancelled"
    ? "no-answer"
    : "unreachable";
}

function words(cause: unknown): string {
  return cause instanceof Error ? cause.message : String(cause);
}
