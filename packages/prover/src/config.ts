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
  "0x1b94335464197ba730fb4d1274fe61cb1cfc5f8ed97f07a91a5d8b7803e03ddb";
export const INTENT_VK_LEN = 115;
export const INTENT_PROOF_LEN = 458;
export const INTENT_PI_LEN = 26;

// The settle proof's own words: the evm proof field count, and its public inputs without the pairing points.
export const SETTLE_PROOF_FIELDS = 322;
export const SETTLE_PI_LEN = 43;

// Proving SRS, pinned by SHA-256 and kept in a directory only this prover writes.
export const SRS_DIR: string =
  process.env.HOWL_SRS_DIR ?? resolve(homedir(), ".howl-srs");
export const SRS_HOSTS: readonly string[] = [
  "https://crs.aztec-cdn.foundation",
  "https://crs.aztec-labs.com",
];
// 9 chunks of 2^17 points: covers swap_settle (log_n 20) with one chunk of headroom.
export const SRS_G1_CHUNK_POINTS = 131072;
export const SRS_G1_CHUNKS = 9;
export const SRS_GRUMPKIN_POINTS = 65536;
// bn254_g1_chunk_hashes.hpp chunks 0-8 and BN254_G2_ELEMENT_SHA256 in
// AztecProtocol/aztec-packages v5.3.0 (ddb0adb); grumpkin is the CDN grumpkin_g1_v2.dat prefix.
export const SRS_G1_CHUNK_SHA256: readonly string[] = [
  "fad8203ae1fd103658d4bb33b2b4cf126a28352b5de4684737cff23cc15fb94b",
  "652de4632b48f5856eaa29ab88dc11a0c35fdb738f02fb87b7e9355cc0717436",
  "1bd8f89c08d1c5000e9dc6a4ecabcfa28b2417676f5700b520c9cf448979ef4c",
  "4a3d5598c4995247b20f8948fb57d4180f71a31182f67e0f3304afe1a0e1f904",
  "3ed6cef0be438d9dd5e5c90d0d381e27ded2dbccbe02f9073136da70a6fb84ea",
  "11032b437a436c1af221ce67af4bc0037c5be7f976bc7b39f77c3f140b0858d4",
  "f925cbcbd122b8a8890b04483cb92f9cb970ce7eb5e4008aa89ff106fbadffe3",
  "edf6b390165207e1c85bc7c4a7654465f7799715765e2161b67c68149f9e7e5f",
  "cb2e273a40ecf31c8e43de099030eaf6803a3a1ad6e0ff9b0869a6799993bc56",
];
export const SRS_G2_SHA256 =
  "01797bfc4de5a96f0e516a9ea4537d18786dc30cb991aca4274c95822b69c32f";
export const SRS_GRUMPKIN_SHA256 =
  "64236c9455e75aeea77a94587ea607eed2e978d2609a421d66bf10bb9698b8fd";
