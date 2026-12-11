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
      "0x1f0efce53a6c1906059886fd5df313e2a6ea067adf1222a94b471cb11450f18e",
  },
  {
    name: "rule_withdraw",
    vkHash:
      "0x07152a63ce11f1909b5278a9e126fee4c0292f41702d90812a23c0e7287a8ea0",
  },
];
