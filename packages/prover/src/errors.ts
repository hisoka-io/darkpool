export class ProofError extends Error {
  constructor(
    public readonly circuit: string,
    message: string,
    public readonly cause?: unknown,
  ) {
    super(`proof failed for ${circuit}: ${message}`);
    this.name = "ProofError";
  }
}

export class ProofInputError extends Error {
  constructor(
    public readonly circuit: string,
    message: string,
  ) {
    super(`invalid input for ${circuit}: ${message}`);
    this.name = "ProofInputError";
  }
}

/** The proof was generated but failed local verification; submitting it would only revert on chain. */
export class UnverifiedProofError extends ProofError {
  constructor(circuit: string) {
    super(
      circuit,
      "the generated proof does not verify against this circuit's verification key, so it was not returned",
    );
    this.name = "UnverifiedProofError";
  }
}

/** A compiled circuit or key is missing, older than its source, or not the one the key manifest names. */
export class ArtifactError extends Error {
  constructor(
    public readonly file: string,
    message: string,
    public readonly cause?: unknown,
  ) {
    super(`circuit artifact ${file}: ${message}`);
    this.name = "ArtifactError";
  }
}

/** A file of the browser prover is missing, or its bytes are not the ones the page pins. */
export class ProverFileError extends Error {
  constructor(
    public readonly file: string,
    message: string,
    public readonly cause?: unknown,
  ) {
    super(`prover file ${file}: ${message}`);
    this.name = "ProverFileError";
  }
}
