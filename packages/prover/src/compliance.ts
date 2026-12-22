import type { AffinePoint } from "@hisoka/wallets/note";
import { complianceKeyInputs } from "./circom/inputs.js";
import { generateProof } from "./prover-base.js";
import type { ProofData } from "./types.js";

/** Public inputs: [C.x, C.y], a key of prime order: what the pool asks for before it takes a new compliance key. */
export async function proveComplianceKey(key: AffinePoint): Promise<ProofData> {
  return generateProof("compliance_key", complianceKeyInputs(key));
}
