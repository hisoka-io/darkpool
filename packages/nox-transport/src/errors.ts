/** Why a request got no usable answer. Never carries a request body. */
export type TransportErrorCode =
  | "unreachable"
  | "no-answer"
  | "refused"
  | "bad-answer"
  | "wrong-chain"
  /** No exit opened a connection to the server, so the request never left. */
  | "unsent"
  | "closed";

/** The road failed: no server's own answer came back. */
export class TransportError extends Error {
  readonly name = "TransportError";
  constructor(
    readonly code: TransportErrorCode,
    message: string,
    /** The HTTP status of a `refused` answer. */
    readonly httpStatus?: number,
    options?: ErrorOptions,
  ) {
    super(message, options);
  }
}

/** The node answered with an error of its own: its numeric `code` and `data` as it sent them. */
export class RpcNodeError extends Error {
  readonly name = "RpcNodeError";
  constructor(
    readonly code: number,
    message: string,
    readonly data?: unknown,
  ) {
    super(message);
  }
}
