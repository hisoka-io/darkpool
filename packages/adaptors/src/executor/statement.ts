import { boundParamsHash, dataHash } from "@hisoka/wallets/note";
import { CIRCUIT_ID, type StatementLayout } from "@hisoka/wallets/tx";
import { getAddress, isHexString } from "ethers";
import { AdaptorError } from "../errors.js";
import type { BoundContext } from "./types.js";

const UINT64_MAX = (1n << 64n) - 1n;

/** `publicInputs` as the statement `layout` describes, each word 32 bytes of hex. */
export function statementWords(
  what: string,
  publicInputs: readonly string[],
  layout: StatementLayout,
): readonly string[] {
  if (publicInputs.length !== layout.length) {
    throw new AdaptorError(
      `${what} requires ${layout.length} public inputs, got ${publicInputs.length}`,
    );
  }
  publicInputs.forEach((input, index) => {
    if (!isHexString(input, 32)) {
      throw new AdaptorError(
        `${what} public input ${index} must be exactly 32 bytes`,
      );
    }
  });
  return publicInputs;
}

/** The context as the ABI's `BoundContext` tuple. */
export function contextTuple(
  what: string,
  ctx: BoundContext,
): [string, bigint, [bigint, bigint]] {
  if (ctx.expiry < 0n || ctx.expiry > UINT64_MAX) {
    throw new AdaptorError(`${what} expiry ${ctx.expiry} must fit uint64`);
  }
  return [
    getAddress(ctx.submitter),
    ctx.expiry,
    [ctx.record[0], ctx.record[1]],
  ];
}

/** The bound hash the pool rebuilds for a plain withdraw statement landing under `ctx` with `actionParams`. */
export function withdrawBoundHash(
  at: { readonly chainId: bigint; readonly pool: string },
  ctx: BoundContext,
  actionParams: string,
): bigint {
  return boundParamsHash({
    chainId: at.chainId,
    pool: getAddress(at.pool),
    circuitId: CIRCUIT_ID.withdraw,
    submitter: getAddress(ctx.submitter),
    expiry: ctx.expiry,
    actionParams,
    dataHash: dataHash([ctx.record[0], ctx.record[1]]),
  });
}
