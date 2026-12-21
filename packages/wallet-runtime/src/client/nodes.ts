import type { ClientProvider } from "./client.js";
import { ClientError } from "./errors.js";

/** How long one node may take over one request before the other one is asked. */
export const NODE_TIMEOUT_MS = 20_000;

/** The node's own words for a failed call or transaction, without ethers' request dump. */
export function nodeReason(cause: unknown): string {
  if (typeof cause !== "object" || cause === null) return String(cause);
  const c = cause as {
    readonly error?: { readonly message?: unknown };
    readonly info?: { readonly error?: { readonly message?: unknown } };
    readonly shortMessage?: unknown;
    readonly message?: unknown;
  };
  for (const said of [
    c.error?.message,
    c.info?.error?.message,
    c.shortMessage,
    c.message,
  ])
    if (typeof said === "string") return said;
  return String(cause);
}

/** A contract that reverts is an answer, and every node gives the same one. */
const isAnswer = (cause: unknown): boolean =>
  typeof cause === "object" &&
  cause !== null &&
  (cause as { readonly code?: unknown }).code === "CALL_EXCEPTION";

/** A node refusing the width of a log request, in the words the public ones use. */
export const isRangeRefusal = (cause: unknown): boolean =>
  /block range|allowed range|range (is )?too|too many (results|logs|blocks)|more than \d+ (results|blocks)|response size/i.test(
    nodeReason(cause),
  );

/**
 * The nodes a client reads from: the first, and a spare that takes over when the one in use refuses, fails or takes too
 * long. It stays with the node that answered last, so one bad node costs one request.
 */
export class ReadNodes {
  #at = 0;

  constructor(
    private readonly nodes: readonly [ClientProvider, ...ClientProvider[]],
    private readonly log: (line: string) => void,
    private readonly timeoutMs: number = NODE_TIMEOUT_MS,
  ) {}

  get count(): number {
    return this.nodes.length;
  }

  /** The place of the node in use. */
  get at(): number {
    return this.#at;
  }

  /** Moves to the other node, when there is one. */
  leave(why: string): void {
    if (this.nodes.length === 1) return;
    this.#at = (this.#at + 1) % this.nodes.length;
    this.log(`  reading from node ${this.#at + 1}: ${why}`);
  }

  /** Asks the node in use, then the others, once each. `keep` names failures the caller handles on the same node. */
  async ask<T>(
    what: string,
    request: (node: ClientProvider) => Promise<T>,
    keep: (cause: unknown) => boolean = () => false,
  ): Promise<T> {
    const said: string[] = [];
    let last: unknown;
    for (let tried = 0; tried < this.nodes.length; tried++) {
      const node = this.nodes[this.#at] as ClientProvider;
      let timer: ReturnType<typeof setTimeout> | undefined;
      try {
        return await Promise.race([
          request(node),
          new Promise<never>((_, reject) => {
            timer = setTimeout(
              () => reject(new Error(`no answer within ${this.timeoutMs} ms`)),
              this.timeoutMs,
            );
          }),
        ]);
      } catch (cause) {
        if (isAnswer(cause) || keep(cause)) throw cause;
        last = cause;
        said.push(nodeReason(cause));
        this.leave(`${what} failed (${nodeReason(cause)})`);
      } finally {
        clearTimeout(timer);
      }
    }
    throw new ClientError(
      "CHAIN_STATE",
      `${what}: no node answers (${said.join("; ")}); check the connection and try again`,
      { request: what },
      last,
    );
  }
}
