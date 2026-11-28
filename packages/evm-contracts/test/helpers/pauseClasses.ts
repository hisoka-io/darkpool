/**
 * How each public, non-governance DarkPool entrypoint behaves under the two pause levels. A new entrypoint fails the
 * classification test in ExitHatch.test.ts until it is placed here, and its class is then checked against the
 * contract. Paths that must never be pause-gated (a root checkpoint the hatch depends on, keystore recovery after a
 * key theft) go in NEVER_PAUSED: they must run under a soft pause and under a hard pause alike.
 */
export const SOFT_GATED = [
  "deposit",
  "privateTransfer",
  "transferMultisig",
  "join",
  "joinMultisig",
  "split",
  "splitMultisig",
  "publicTransfer",
  "settle",
] as const;

/**
 * Open under a soft pause, shut only by a hard pause of at most 72 hours. Withdraws are outflow-capped; publicClaim
 * moves no token and turns escrowed memo value into a note that leaves through the capped withdraw.
 */
export const HATCH = ["withdraw", "withdrawMultisig", "publicClaim"] as const;

export const NEVER_PAUSED: readonly string[] = ["checkpoint"];
