import { KS_DEPTH, assertSlot, assertU64 } from "@hisoka/wallets/keystore";
import { ProofInputError } from "../../errors.js";

export function keystorePath(
  circuit: string,
  slot: bigint,
  path: readonly bigint[],
): string[] {
  if (path.length !== KS_DEPTH)
    throw new ProofInputError(
      circuit,
      `path has ${path.length} siblings, want ${KS_DEPTH}`,
    );
  try {
    assertSlot(slot);
  } catch (err) {
    throw new ProofInputError(
      circuit,
      err instanceof Error ? err.message : String(err),
    );
  }
  return path.map((s) => s.toString());
}

export function keystoreU64(circuit: string, field: string, v: bigint): string {
  try {
    assertU64(field, v);
  } catch (err) {
    throw new ProofInputError(
      circuit,
      err instanceof Error ? err.message : String(err),
    );
  }
  return v.toString();
}
