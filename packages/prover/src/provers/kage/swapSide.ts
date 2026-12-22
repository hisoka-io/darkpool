import { swapSideInputs } from "../../circom/inputs.js";
import { generateProof } from "../../prover-base.js";
import type { ProofData } from "../../types.js";
import type { SwapSideInputs } from "./types.js";

/**
 * Proves one trader's side of a swap; `SWAP_SIDE_LAYOUT` names its public words. One side alone mints what it
 * receives out of nothing, so the pool takes it only beside the other side, with matching legs.
 */
export async function proveSwapSide(
  inputs: SwapSideInputs,
): Promise<ProofData> {
  return generateProof("kage_side", swapSideInputs(inputs));
}
