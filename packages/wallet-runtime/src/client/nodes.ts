import type { ClientProvider } from "./client.js";
import { nodeReason } from "../errors.js";
import { ClientError } from "./errors.js";

/** How long one node may take over one request before the other one is asked. */
export const NODE_TIMEOUT_MS = 20_000;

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

  /** What every node says that answers at all. */
  async everyone<T>(
    request: (node: ClientProvider) => Promise<T>,
  ): Promise<T[]> {
    const said = await Promise.allSettled(
      this.nodes.map((node) => this.#bounded(request(node))),
    );
    return said.flatMap((s) => (s.status === "fulfilled" ? [s.value] : []));
  }

  #bounded<T>(answer: Promise<T>): Promise<T> {
    let timer: ReturnType<typeof setTimeout> | undefined;
    return Promise.race([
      answer,
      new Promise<never>((_, reject) => {
        timer = setTimeout(
          () => reject(new Error(`no answer within ${this.timeoutMs} ms`)),
          this.timeoutMs,
        );
      }),
    ]).finally(() => clearTimeout(timer));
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
      try {
        return await this.#bounded(request(node));
      } catch (cause) {
        if (isAnswer(cause) || keep(cause)) throw cause;
        last = cause;
        said.push(nodeReason(cause));
        this.leave(`${what} failed (${nodeReason(cause)})`);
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
