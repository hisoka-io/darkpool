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
      "0x2c3b79fbfd8ac7f545c8030666b5eedad283e2ed4a0dd8a739ea51288d5b4977",
  },
  {
    name: "withdraw",
    vkHash:
      "0x00f9d855ddf2bc9a4bb18f1a60e0dec36b70a4a8e201f557cee78aa50bc28bdb",
  },
  {
    name: "transfer",
    vkHash:
      "0x0995f663bec335949fd29603db612bffd1544ff995b5bc9b27e2b5fe06ab4dab",
  },
  {
    name: "split",
    vkHash:
      "0x113be80477d38ed11242cb24d85507f7237df5f8724fa8eb6df1fca9f8c626a6",
  },
  {
    name: "join",
    vkHash:
      "0x0250bc7fe3131ff6a8fa4fc9d1a436108df15e0fefbc69b6000ceb3b8c8a2107",
  },
  {
    name: "public_claim",
    vkHash:
      "0x2e102919f46f967aa04516ac6b9c13b853bf2298d424ecd1f1ad547722e0de98",
  },
];
