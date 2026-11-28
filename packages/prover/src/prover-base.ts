import { Barretenberg, UltraHonkBackend } from "@aztec/bb.js";
import { CompiledCircuit, InputMap, Noir } from "@noir-lang/noir_js";
import { ProofData } from "./types.js";
import { ProofError, UnverifiedProofError } from "./errors.js";
import { ensurePinnedSrs } from "./srs.js";

const BB_THREADS = Math.max(
  1,
  parseInt(process.env.BB_THREADS ?? "16", 10) || 16,
);

let bbInitialized = false;

// The native backend's bb child takes its CRS directory from CRS_PATH at spawn; crsPath reaches only WASM.
async function initOnPinnedSrs(crsPath: string): Promise<void> {
  const prior = process.env.CRS_PATH;
  process.env.CRS_PATH = crsPath;
  try {
    await Barretenberg.initSingleton({ threads: BB_THREADS, crsPath });
  } finally {
    if (prior === undefined) delete process.env.CRS_PATH;
    else process.env.CRS_PATH = prior;
  }
}

export async function ensureBBInitialized(): Promise<Barretenberg> {
  if (!bbInitialized) {
    await initOnPinnedSrs(await ensurePinnedSrs());
    bbInitialized = true;
  }
  return Barretenberg.getSingleton();
}

export async function generateProof(
  circuitName: string,
  rawCircuit: { bytecode: string; abi: unknown },
  noirInputs: InputMap,
): Promise<ProofData> {
  const circuit = rawCircuit as CompiledCircuit;
  const noir = new Noir(circuit);
  const api = await ensureBBInitialized();
  const backend = new UltraHonkBackend(circuit.bytecode, api);

  let generated: { proof: Uint8Array; publicInputs: string[] };
  let verified: boolean;
  try {
    const { witness } = await noir.execute(noirInputs);
    generated = await backend.generateProof(witness, {
      verifierTarget: "evm",
    });
    verified = await backend.verifyProof(generated, {
      verifierTarget: "evm",
    });
  } catch (err) {
    throw new ProofError(
      circuitName,
      err instanceof Error ? err.message : String(err),
      err,
    );
  }
  if (!verified) throw new UnverifiedProofError(circuitName);
  return {
    proof: generated.proof,
    publicInputs: generated.publicInputs,
    verified,
  };
}
