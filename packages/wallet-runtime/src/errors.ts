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
] as const;

export type RuntimeErrorCode = (typeof RUNTIME_ERROR_CODES)[number];

/**
 * The one error type the runtime throws. `context` names the quantities involved so a caller can act on
 * the failure without parsing the message; an underlying error rides along as `cause`.
 */
export class WalletRuntimeError extends Error {
  readonly code: RuntimeErrorCode;
  readonly context: Readonly<Record<string, string>>;

  constructor(
    code: RuntimeErrorCode,
    message: string,
    context: Readonly<Record<string, string>> = {},
    cause?: unknown,
  ) {
    super(`${code}: ${message}`, cause === undefined ? undefined : { cause });
    this.name = "WalletRuntimeError";
    this.code = code;
    this.context = Object.freeze({ ...context });
  }
}

export function describeCause(cause: unknown): string {
  return cause instanceof Error ? cause.message : String(cause);
}
