export interface ProofData {
  proof: Uint8Array;
  publicInputs: string[];
  /** Always true: a proof that fails local verification is never returned (`UnverifiedProofError`). */
  verified: true;
}
