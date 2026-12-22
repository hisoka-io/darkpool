export const CLIENT_ERROR_CODES = [
  "CONFIG",
  "CHAIN_STATE",
  "NOTE_SELECTION",
  "SUBMISSION",
  "RESTORE_MISMATCH",
  "RACE",
  "PROOF_MISMATCH",
  "DELEGATION",
] as const;

export type ClientErrorCode = (typeof CLIENT_ERROR_CODES)[number];

/** The client's one error type: `context` names the quantities involved so the user can act on it. `RACE` means
 *  another user's transaction moved the state an action was built on; the client re-syncs and builds it again.
 *  `PROOF_MISMATCH` means the prover answered with another statement than the wallet's, `DELEGATION` that a witness may
 *  not leave the device on these terms; the action was not sent in either case. */
export class ClientError extends Error {
  readonly code: ClientErrorCode;
  readonly context: Readonly<Record<string, string>>;

  constructor(
    code: ClientErrorCode,
    message: string,
    context: Readonly<Record<string, string>> = {},
    cause?: unknown,
  ) {
    super(`${code}: ${message}`, cause === undefined ? undefined : { cause });
    this.name = "ClientError";
    this.code = code;
    this.context = Object.freeze({ ...context });
  }
}
