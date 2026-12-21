import { homedir } from "node:os";
import { resolve } from "node:path";

// swap_settle (outer) proving/verifier-gen need native bb: recursion is excluded from the bb.js WASM build.
export const BB_NATIVE_PATH: string =
  process.env.BB_NATIVE_PATH ?? resolve(homedir(), ".bb", "bb");
export const BB_NATIVE_VERSION = "5.3.0";

// verify_proof_with_type proof type: 6 is an UltraHonk zero-knowledge proof (the noir-recursive target).
export const KAGE_PROOF_TYPE = 6;

// Must equal kage_lib INTENT_VK_HASH and its widths, or swap_settle rejects every real intent proof.
export const INTENT_VK_HASH =
  "0x24025156322f10100d477037b7cabd5c8966b7c1578be514a3b755d75a18b337";
export const INTENT_VK_LEN = 115;
export const INTENT_PROOF_LEN = 458;
export const INTENT_PI_LEN = 26;

// The settle proof's own words: the evm proof field count, and its public inputs without the pairing points.
export const SETTLE_PROOF_FIELDS = 322;
export const SETTLE_PI_LEN = 61;

// Proving SRS, pinned by SHA-256 and kept in a directory only this prover writes.
export const SRS_DIR: string =
  process.env.HOWL_SRS_DIR ?? resolve(homedir(), ".howl-srs");
export * from "./srs-pins.js";
