/**
 * The page's entry of the prover: what runs in a browser as it is. The witness calculator and the input mappers import
 * no Node module; the Groth16 prover of a page is the wasm build in `packages/circuits-circom/prover-wasm`, which takes
 * the witness these make.
 */
export {
  BLS12_381_R,
  type CircomInput,
  type CircomWitness,
  CircomWitnessCalculator,
} from "./circom/witness.js";
export { CircomWitnessError } from "./circom/errors.js";
export {
  depositInputs,
  joinInputs,
  keystoreRegisterInputs,
  splitInputs,
  transferInputs,
  withdrawInputs,
} from "./circom/inputs.js";
export { ProofError, ProofInputError, UnverifiedProofError } from "./errors.js";
export type { ProofData } from "./types.js";
