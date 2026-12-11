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
// hash pinned in kage_lib and config.ts); the settle proof needs native bb (bb.js WASM excludes recursion) and is
// verified on chain for the settlement module.
export const KAGE_CIRCUITS = [
  { name: "swap_intent", verifier: null },
  { name: "swap_settle", verifier: "KageVerifier.sol" },
];

// Keystore mutations, verified by the Keystore contract (not DarkPool).
export const KEYSTORE_CIRCUITS = [
  { name: "keystore_register", verifier: "KeystoreRegisterVerifier.sol" },
  { name: "keystore_rotate", verifier: "KeystoreRotateVerifier.sol" },
];

// Test-only rule examples (packages/circuits/examples), proven through DarkPool's reserved rule slots by the
// evm-contracts RuleExample suite. Their verifiers go to contracts/test/rule-examples, outside every deploy path, and
// each VK hash is pinned here.
export const EXAMPLE_CIRCUITS = [
  {
    name: "rule_deposit",
    vkHash:
      "0x2a947cd3e275aef3e3e89d35b2bf0513694945c65950d685e64dbfca937f492b",
  },
  {
    name: "rule_withdraw",
    vkHash:
      "0x00cdc76fe317d43ac161947f188c790f0316d5a74a52e0ac496fd4ce0a7b7518",
  },
];
