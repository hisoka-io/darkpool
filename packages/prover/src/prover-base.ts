import {
  circuitArtifacts,
  residentTransferArtifacts,
  verifyingKey,
} from "./circom/artifacts.js";
import {
  defaultProverPath,
  type Groth16Proof,
  prove,
  verify,
} from "./circom/groth16.js";
import { ResidentTransferWorker } from "./circom/resident-transfer.js";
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
  return witnessAndProve(circuit, input, files, files.vk, (wtns) =>
    prove({ r1cs: files.r1cs, wtns, pk: files.pk }),
  );
}

async function witnessAndProve(
  circuit: string,
  input: CircomInput,
  files: { readonly wasm: Uint8Array; readonly publicWords: number },
  vk: string | Uint8Array,
  makeProof: (wtns: Uint8Array) => Promise<Groth16Proof>,
  residentProver?: string,
): Promise<ProofData> {
  let proof: Groth16Proof;
  let verified: boolean;
  try {
    const calculator = await CircomWitnessCalculator.load(files.wasm);
    const witness =
      residentProver === undefined
        ? await calculator.calculate(input)
        : await calculator.calculateForProof(input, files.publicWords);
    try {
      proof = await makeProof(witness.wtns);
    } finally {
      witness.wtns.fill(0);
    }
    assertStatement(
      circuit,
      proof,
      witness.values.slice(1, 1 + files.publicWords),
    );
    verified = await verify({ vk, proof, prover: residentProver });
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

export interface ResidentTransferSession {
  prove(input: CircomInput): Promise<ProofData>;
  close(): Promise<void>;
}

const RESIDENT_IDLE_MS = 30_000;
const MAX_RESIDENT_IDLE_MS = 300_000;

/** Pins one sequential Node transfer worker. After the idle deadline, open a new session. */
export async function openResidentTransfer(
  binary: string = defaultProverPath(),
  circuitsDir: string = CIRCUITS_DIR,
  idleTimeoutMs: number = RESIDENT_IDLE_MS,
): Promise<ResidentTransferSession> {
  if (process.platform !== "linux")
    throw new ProofError("transfer", "the resident prover requires Linux");
  if (
    !Number.isSafeInteger(idleTimeoutMs) ||
    idleTimeoutMs < 1 ||
    idleTimeoutMs > MAX_RESIDENT_IDLE_MS
  )
    throw new RangeError(
      `resident idle timeout must be from 1 to ${MAX_RESIDENT_IDLE_MS} ms`,
    );
  const files = await residentTransferArtifacts(circuitsDir);
  let resource:
    | { files: typeof files; worker: ResidentTransferWorker }
    | undefined = {
    files,
    worker: await ResidentTransferWorker.open(binary, files),
  };
  let active: Promise<ProofData> | undefined;
  let closing: Promise<void> | undefined;
  let idle: NodeJS.Timeout | undefined;

  function close(): Promise<void> {
    clearTimeout(idle);
    if (closing) return closing;
    const worker = resource?.worker;
    resource = undefined;
    closing = Promise.allSettled([
      worker?.close(active !== undefined),
      active,
    ]).then(([shutdown]) => {
      if (shutdown.status === "rejected") throw shutdown.reason;
    });
    return closing;
  }

  function armIdle(): void {
    idle = setTimeout(() => {
      void close().catch(() => {});
    }, idleTimeoutMs);
    idle.unref();
  }
  armIdle();

  return {
    async prove(input) {
      if (!resource || active || !resource.worker.available)
        throw new ProofError("transfer", "resident session is busy or closed");
      clearTimeout(idle);
      const { files, worker } = resource;
      active = witnessAndProve(
        "transfer",
        input,
        files,
        files.vkBytes,
        (wtns) => worker.prove(wtns),
        binary,
      );
      try {
        const result = await active;
        if (!resource)
          throw new ProofError(
            "transfer",
            "resident session closed during proving",
          );
        return result;
      } finally {
        active = undefined;
        if (resource?.worker.available) armIdle();
        else if (resource) {
          // A dead worker cannot serve this session. Release its pinned buffers.
          void close().catch(() => {});
        }
      }
    },
    close,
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
