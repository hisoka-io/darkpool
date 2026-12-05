// Keep in step with circuits/Nargo.toml members and the circuit ids in contracts/libraries/CircuitIds.sol. Native bb
// --optimized writes each verifier; its VK_HASH is pinned in vk-hashes.json and the golden copy.
export const CIRCUITS = [
  { name: "deposit", verifier: "DepositVerifier.sol" },
  { name: "withdraw", verifier: "WithdrawVerifier.sol" },
  { name: "transfer", verifier: "TransferVerifier.sol" },
  { name: "join", verifier: "JoinVerifier.sol" },
  { name: "split", verifier: "SplitVerifier.sol" },
  { name: "posting", verifier: "PostingVerifier.sol" },
];

// Kage: the intent proof has no verifier of its own (swap_settle verifies it inside, under the noir-recursive key
// hash pinned in kage_lib and config.ts); the settle proof needs native bb (bb.js WASM excludes recursion).
export const KAGE_CIRCUITS = [{ name: "swap_intent", verifier: null }];

// swap_settle: compiled and VK-pinned (evm, --optimized VK_HASH) until its verifier lands with the settlement
// module.
export const KAGE_PINS = [
  {
    name: "swap_settle",
    vkHash:
      "0x095d242b8d901f3b47eb88b12c2523faa56f11cbfcb114d3e592e82c19cb2a07",
  },
];

// Keystore mutations, verified by the Keystore contract (not DarkPool).
export const KEYSTORE_CIRCUITS = [
  { name: "keystore_register", verifier: "KeystoreRegisterVerifier.sol" },
  { name: "keystore_rotate", verifier: "KeystoreRotateVerifier.sol" },
];
