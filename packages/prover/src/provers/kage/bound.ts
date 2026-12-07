import { boundParamsHash, swapActionParams } from "@hisoka/wallets/note";
import { ProofInputError } from "../../errors.js";

/** What both sides of one settlement sign alike. */
export interface SwapSettlementContext {
  chainId: bigint;
  pool: string;
  /** the settle circuit's id in the verifier router */
  settleCircuitId: bigint;
  /** the settlement module: the only submitter either side's bound hash names */
  settlementModule: string;
  /** Keystore.rootWindow in seconds, read from the chain */
  keystoreWindow: bigint;
}

/** One side's own words: its proof time (the time word's `now`), expiry, terms commitment and sender record hash. */
export interface SwapSideBound {
  now: bigint;
  expiry: bigint;
  termsCommitment: bigint;
  dataHash: string;
}

/**
 * The bound hash one side signs. Its expiry must lie after `now` and within the keystore window of it: a side can
 * never settle after that window anyway, since the pool refuses a proof time older than the window, so a later
 * expiry would only promise what the chain will not honour.
 */
export function swapBoundHash(
  ctx: SwapSettlementContext,
  side: SwapSideBound,
): bigint {
  if (ctx.keystoreWindow <= 0n)
    throw new ProofInputError(
      "swap_settle",
      `keystore window ${ctx.keystoreWindow} s must be positive`,
    );
  if (side.expiry <= side.now)
    throw new ProofInputError(
      "swap_settle",
      `swap expiry ${side.expiry} must be after the proof time ${side.now}`,
    );
  if (side.expiry - side.now > ctx.keystoreWindow)
    throw new ProofInputError(
      "swap_settle",
      `swap expiry ${side.expiry} is more than the keystore window (${ctx.keystoreWindow} s) after the proof time ${side.now}`,
    );
  return boundParamsHash({
    chainId: ctx.chainId,
    pool: ctx.pool,
    circuitId: ctx.settleCircuitId,
    submitter: ctx.settlementModule,
    expiry: side.expiry,
    actionParams: swapActionParams(side.termsCommitment),
    dataHash: side.dataHash,
  });
}
