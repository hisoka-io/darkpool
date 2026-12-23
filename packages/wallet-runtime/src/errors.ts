export const RUNTIME_ERROR_CODES = [
  "CONFIG_INVALID",
  "RPC_TRANSPORT",
  "RPC_CAPABILITY",
  "RPC_RESPONSE_INVALID",
  "HEAD_REORGED",
  "REORG_TOO_DEEP",
  "PUBLIC_INPUT_MISMATCH",
  "STORE_LOCKED",
  "STORE_UNREADABLE",
  "STORE_FAILED",
] as const;

export type RuntimeErrorCode = (typeof RUNTIME_ERROR_CODES)[number];

/**
 * The one error type the runtime throws. `context` names the quantities involved so a caller can act on
 * the failure without parsing the message; an underlying error rides along as `cause`.
 */
export class WalletRuntimeError extends Error {
  readonly code: RuntimeErrorCode;
  readonly context: Readonly<Record<string, string>>;
  /** The message without its code, for a person to read. */
  readonly sentence: string;

  constructor(
    code: RuntimeErrorCode,
    message: string,
    context: Readonly<Record<string, string>> = {},
    cause?: unknown,
  ) {
    super(`${code}: ${message}`, cause === undefined ? undefined : { cause });
    this.name = "WalletRuntimeError";
    this.code = code;
    this.sentence = message;
    this.context = Object.freeze({ ...context });
  }
}

export function describeCause(cause: unknown): string {
  return cause instanceof Error ? cause.message : String(cause);
}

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
