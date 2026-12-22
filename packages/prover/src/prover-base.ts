import { circuitArtifacts, verifyingKey } from "./circom/artifacts.js";
import { type Groth16Proof, prove, verify } from "./circom/groth16.js";
import { CircomWitnessCalculator, type CircomInput } from "./circom/witness.js";
import { CIRCUITS_DIR } from "./config.js";
import { ProofError, UnverifiedProofError } from "./errors.js";
import type { ProofData } from "./types.js";

function asProofError(circuit: string, err: unknown): ProofError {
  return new ProofError(
    circuit,
    err instanceof Error ? err.message : String(err),
    err,
  );
}

function assertStatement(
  circuit: string,
  proof: Groth16Proof,
  statement: readonly bigint[],
): void {
  if (
    proof.publicInputs.length !== statement.length ||
    proof.publicInputs.some((w, i) => BigInt(w) !== statement[i])
  )
    throw new ProofError(
      circuit,
      `the proof's ${proof.publicInputs.length} public words are not the ${statement.length} words the witness computed`,
    );
}

/** Witness, proof and local verification of one circuit, on the files the key manifest names. */
export async function generateProof(
  circuit: string,
  input: CircomInput,
  circuitsDir: string = CIRCUITS_DIR,
): Promise<ProofData> {
  const files = await circuitArtifacts(circuit, circuitsDir);
  let proof: Groth16Proof;
  let verified: boolean;
  try {
    const calculator = await CircomWitnessCalculator.load(files.wasm);
    const witness = await calculator.calculate(input);
    proof = await prove({ r1cs: files.r1cs, wtns: witness.wtns, pk: files.pk });
    assertStatement(
      circuit,
      proof,
      witness.values.slice(1, 1 + files.publicWords),
    );
    verified = await verify({ vk: files.vk, proof });
  } catch (err) {
    if (err instanceof ProofError) throw err;
    throw asProofError(circuit, err);
  }
  if (!verified) throw new UnverifiedProofError(circuit);
  return {
    proof: new Uint8Array(Buffer.from(proof.proof.slice(2), "hex")),
    publicInputs: [...proof.publicInputs],
    verified,
  };
}

/** Checks another party's proof under this circuit's own key, so a proof of any other circuit is refused. */
export async function verifyProof(
  circuit: string,
  proof: Pick<ProofData, "proof" | "publicInputs">,
  circuitsDir: string = CIRCUITS_DIR,
): Promise<boolean> {
  const vk = await verifyingKey(circuit, circuitsDir);
  try {
    return await verify({
      vk,
      proof: {
        proof: `0x${Buffer.from(proof.proof).toString("hex")}`,
        publicInputs: proof.publicInputs.map((w) => w as `0x${string}`),
      },
    });
  } catch (err) {
    throw asProofError(circuit, err);
  }
}
