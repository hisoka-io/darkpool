import { UltraHonkBackend } from "@aztec/bb.js";
import { CompiledCircuit, InputMap, Noir } from "@noir-lang/noir_js";
import { Buffer } from "node:buffer";
import { circuit } from "../../generated/swap_intent_circuit.js";
import { ProofError, UnverifiedProofError } from "../../errors.js";
import { ensureBBInitialized } from "../../prover-base.js";
import {
  INTENT_PI_LEN,
  INTENT_PROOF_LEN,
  INTENT_VK_LEN,
} from "../../config.js";
import { contextInput, outputInput, spendInput, u128 } from "./inputs.js";
import type { SwapIntentInputs, SwapIntentProof } from "./types.js";

const CIRCUIT = "swap_intent";

// noir-recursive emits the proof and key that swap_settle's std::verify_proof_with_type consumes.
const RECURSIVE = { verifierTarget: "noir-recursive" } as const;

/** The intent proof was generated but failed local verification; no maker could settle it. */
export class UnverifiedIntentProofError extends UnverifiedProofError {
  constructor() {
    super(CIRCUIT);
    this.name = "UnverifiedIntentProofError";
  }
}

export function swapIntentInputMap(inputs: SwapIntentInputs): InputMap {
  return {
    ...contextInput(CIRCUIT, inputs.context),
    ...spendInput(CIRCUIT, inputs.spend),
    give_value: u128(CIRCUIT, "giveValue", inputs.giveValue),
    ...outputInput(CIRCUIT, "change", inputs.change),
    ...outputInput(CIRCUIT, "received", inputs.received),
  };
}

function words(bytes: Uint8Array): string[] {
  const out: string[] = [];
  for (let i = 0; i < bytes.length; i += 32)
    out.push("0x" + Buffer.from(bytes.subarray(i, i + 32)).toString("hex"));
  return out;
}

/** Proves the taker's side of a swap on bb.js, client side; the proof is what the maker's settle verifies. */
export async function proveSwapIntent(
  inputs: SwapIntentInputs,
): Promise<SwapIntentProof> {
  const noirInputs = swapIntentInputMap(inputs);
  const api = await ensureBBInitialized();
  const backend = new UltraHonkBackend(
    (circuit as CompiledCircuit).bytecode,
    api,
  );
  try {
    const { witness } = await new Noir(circuit as CompiledCircuit).execute(
      noirInputs,
    );
    const { proof, publicInputs } = await backend.generateProof(
      witness,
      RECURSIVE,
    );
    const verified = await backend.verifyProof(
      { proof, publicInputs },
      RECURSIVE,
    );
    if (!verified) throw new UnverifiedIntentProofError();
    const art = await backend.generateRecursiveProofArtifacts(
      proof,
      publicInputs.length,
      RECURSIVE,
    );
    const proofAsFields = words(proof);
    if (
      art.vkAsFields.length !== INTENT_VK_LEN ||
      proofAsFields.length !== INTENT_PROOF_LEN ||
      publicInputs.length !== INTENT_PI_LEN
    ) {
      throw new ProofError(
        CIRCUIT,
        `recursion width drift: vk=${art.vkAsFields.length} proof=${proofAsFields.length} pi=${publicInputs.length}`,
      );
    }
    return {
      proof,
      proofAsFields,
      publicInputs,
      vkAsFields: art.vkAsFields,
      vkHash: art.vkHash,
      verified: true,
    };
  } catch (err) {
    if (err instanceof ProofError) throw err;
    throw new ProofError(
      CIRCUIT,
      err instanceof Error ? err.message : String(err),
      err,
    );
  }
}
