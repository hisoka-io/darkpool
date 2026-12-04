// Keep in step with circuits/Nargo.toml members and the CIRCUIT_* ids in DarkPool.sol.
export const CIRCUITS = [];

// Kage: the inner intent proof has no verifier; the outer settle verifier needs native bb (bb.js WASM excludes
// recursion).
export const KAGE_CIRCUITS = [];

// Keystore mutations, verified by the Keystore contract (not DarkPool).
export const KEYSTORE_CIRCUITS = [];

// Note circuits: compiled and VK-pinned (evm, --optimized VK_HASH); no verifier is committed for them.
export const NOTE_CIRCUITS = [
  {
    name: "deposit",
    vkHash:
      "0x2d9d71a5e4716293f24ff86c6941b1bfa431550b1217dbf33779f1236bbe2f35",
  },
  {
    name: "withdraw",
    vkHash:
      "0x271d6ab3349a58a225e9a550f24396fa47ff3d638319d266f18bd1569bbe4507",
  },
  {
    name: "transfer",
    vkHash:
      "0x2a2403405db0799ba758f2e1e8dd2a39d056d9fe7c9e73167ff05ac1af2f018a",
  },
  {
    name: "split",
    vkHash:
      "0x2fafce37ba81f7ef4d9087b54b21fc5f7c1e237b0b26ef9d905996d1874be356",
  },
  {
    name: "join",
    vkHash:
      "0x0b86826302f96e58a6bf315317c2c914fd6c6874a93176b160e35103d5f7adee",
  },
  {
    name: "public_claim",
    vkHash:
      "0x0f2a0f9d657127a9779b74c58a643d7a0e77d704198a6f82059a457178a0a96e",
  },
];
