/**
 * How each public, non-governance DarkPool entrypoint behaves under the two pause levels. A new entrypoint fails the
 * classification test in ExitHatch.test.ts until it is placed here, and its class is then checked against the
 * contract. Paths that must never be pause-gated (a root checkpoint the hatch depends on, keystore recovery after a
 * key theft) go in NEVER_PAUSED: they must run under a soft pause and under a hard pause alike.
 */
export const SOFT_GATED = [
  "deposit",
  "privateTransfer",
  "join",
  "split",
  "settle",
] as const;

/**
 * Open under a soft pause, shut only by a hard pause of at most 72 hours. Each pays out through the capped withdraw
 * payout; an adaptor spend completes partial notes from what its adaptor returns.
 */
export const HATCH = ["withdraw", "withdrawFee", "withdrawToAdaptor"] as const;

export const NEVER_PAUSED: readonly string[] = ["checkpoint"];
