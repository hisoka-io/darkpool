// Keep in step with circuits/Nargo.toml members and the circuit ids in contracts/libraries/CircuitIds.sol. Each
// verifier is generated with native bb --optimized; its VK_HASH is pinned in vk-hashes.json and the golden copy.
export const CIRCUITS = [
  { name: "deposit", verifier: "DepositVerifier.sol" },
  { name: "withdraw", verifier: "WithdrawVerifier.sol" },
  { name: "transfer", verifier: "TransferVerifier.sol" },
  { name: "join", verifier: "JoinVerifier.sol" },
  { name: "split", verifier: "SplitVerifier.sol" },
  { name: "posting", verifier: "PostingVerifier.sol" },
];

// Kage: the inner intent proof has no verifier; the outer settle verifier needs native bb (bb.js WASM excludes
// recursion).
export const KAGE_CIRCUITS = [];

// Keystore mutations, verified by the Keystore contract (not DarkPool).
export const KEYSTORE_CIRCUITS = [
  { name: "keystore_register", verifier: "KeystoreRegisterVerifier.sol" },
  { name: "keystore_rotate", verifier: "KeystoreRotateVerifier.sol" },
];
