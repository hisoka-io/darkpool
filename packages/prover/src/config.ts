import { fileURLToPath } from "node:url";

/** The circom package whose compiled circuits, keys and key manifest this prover reads. */
export const CIRCUITS_DIR: string =
  process.env.HOWL_CIRCUITS_DIR ??
  fileURLToPath(new URL("../../circuits-circom", import.meta.url));
