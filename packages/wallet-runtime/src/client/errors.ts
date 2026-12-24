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
  "NODE_INCOMPLETE",
  "WRONG_NETWORK",
  "ACTION_OPEN",
  "UNCONFIRMED",
  "ADDRESS_LIMIT",
  "NO_ACCOUNT",
  "DECLINED",
  "ABOVE_LIMIT",
  "INSUFFICIENT_FUNDS",
  "BAD_INPUT",
  "EARLIER_LANDED",
  "NOTE_SPENT",
  "NO_GAS",
  "FEE_TOO_HIGH",
  "NO_FEE_NOTE",
  "PROVER",
] as const;

export type ClientErrorCode = (typeof CLIENT_ERROR_CODES)[number];

/** The client's one error type: `context` names the quantities involved so the user can act on it. `RACE` means
 *  another user's transaction moved the state an action was built on; the client re-syncs and builds it again.
 *  `PROOF_MISMATCH` means the prover answered with another statement than the wallet's, `PROOF_INVALID` that the pool's
 *  verifier refuses its proof, `DELEGATION` that a witness may not leave the device on these terms; this wallet did not
 *  send the action in any of the three.
 *  `NODE_INCOMPLETE`: the log rows a node served do not match the chain. `WRONG_NETWORK`: the sending account sits on
 *  another network, and nothing was sent. `ACTION_OPEN`: another action runs, or one sent earlier may still land.
 *  `UNCONFIRMED`: the action was sent and its result is not known yet. `NO_ACCOUNT`: the wallet has no public account to
 *  send from. `DECLINED`: the user declined the transaction, and nothing was sent. `ABOVE_LIMIT`: the pool takes or pays
 *  out less than that. `EARLIER_LANDED`: an action whose result was unknown has landed, so a repeat was held back.
 *  `NOTE_SPENT`: another action spent the note, so this one can no longer land. `NO_GAS`: the public account cannot pay the fee. `FEE_TOO_HIGH`: an exit asks more than the
 *  fee agreed to, and nothing was sent. `NO_FEE_NOTE`: the wallet holds no second note that covers the fee, and nothing
 *  was sent. `PROVER`: the proof was not made, and nothing was sent. */
export class ClientError extends Error {
  readonly code: ClientErrorCode;
  readonly context: Readonly<Record<string, string>>;
  /** The message without its code, for a person to read. */
  readonly sentence: string;

  constructor(
    code: ClientErrorCode,
    message: string,
    context: Readonly<Record<string, string>> = {},
    cause?: unknown,
  ) {
    super(`${code}: ${message}`, cause === undefined ? undefined : { cause });
    this.name = "ClientError";
    this.code = code;
    this.sentence = message;
    this.context = Object.freeze({ ...context });
  }
}
