export const CLIENT_ERROR_CODES = [
  "CONFIG",
  "CHAIN_STATE",
  "NOTE_SELECTION",
  "SUBMISSION",
  "RESTORE_MISMATCH",
  "RACE",
  "PROOF_MISMATCH",
  "PROOF_INVALID",
  "DELEGATION",
  "ON_CHAIN",
  "NOTE_SPENT",
  "OUTCOME_UNKNOWN",
] as const;

export type ClientErrorCode = (typeof CLIENT_ERROR_CODES)[number];

/** The client's one error type: `context` names the quantities involved so the user can act on it. `RACE` means
 *  another user's transaction moved the state an action was built on; the client re-syncs and builds it again.
 *  `PROOF_MISMATCH` means the prover answered with another statement than the wallet's, `PROOF_INVALID` that the pool's
 *  verifier refuses its proof, `DELEGATION` that a witness may not leave the device on these terms; this wallet did not
 *  send the action in any of the three. `ON_CHAIN` means the action is on chain, though something about it could not be
 *  read or another transaction landed it: never send it again. `NOTE_SPENT` means another action spent the note, so
 *  this one can no longer land. `OUTCOME_UNKNOWN` means a transaction may still land: look before repeating it. */
export class ClientError extends Error {
  readonly code: ClientErrorCode;
  /** The message without its code. */
  readonly detail: string;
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
    this.detail = message;
    this.context = Object.freeze({ ...context });
  }
}
