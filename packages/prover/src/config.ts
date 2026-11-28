import { homedir } from "node:os";
import { resolve } from "node:path";

// swap_settle (outer) proving/verifier-gen need native bb: recursion is excluded from the bb.js WASM build.
export const BB_NATIVE_PATH: string =
  process.env.BB_NATIVE_PATH ?? resolve(homedir(), ".bb", "bb");
export const BB_NATIVE_VERSION = "5.3.0";

// verify_proof_with_type proof-type: 6 = HONK_ZK; 7 (HN_FINAL) is rejected by UltraBuilder.
export const KAGE_PROOF_TYPE = 6;

// Must equal kage_lib INTENT_VK_HASH, or swap_settle rejects every real proof.
export const INTENT_VK_HASH =
  "0x1cd5ceab3c69dd8565042c07da330f1852fd94b5340d9ea5ee0cb30f66605c03";
export const INTENT_VK_LEN = 115;
export const INTENT_PROOF_LEN = 458;
export const INTENT_PI_LEN = 27;

// 42 = KageVerifier NUMBER_OF_PUBLIC_INPUTS (50) - PAIRING_POINTS_SIZE (8).
export const SETTLE_PROOF_FIELDS = 322;
export const SETTLE_PI_LEN = 42;
