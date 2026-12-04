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
      "0x2064d22bfb1d4a2027a1ae6b8d485ea127e88d9507982ec812b209eee55d4a2b",
  },
  {
    name: "withdraw",
    vkHash:
      "0x0cd27e30ccd87e4d4805eee4d99331e7581a7e8ee123e89b3cb020ec6abbb94d",
  },
  {
    name: "transfer",
    vkHash:
      "0x0ba633510e579e6114d6ff5a274bc47f827f1123b9789de5f1ac2132f6a0a016",
  },
  {
    name: "split",
    vkHash:
      "0x128681454cbd4dd5f6d04c7046a78efc35e219ab0fa04a1521822bb2ec4e5b04",
  },
  {
    name: "join",
    vkHash:
      "0x23f08e7e424bfd9984fc6796f8a8e0b39fc4889689ca2af1e1e87dd9454355ef",
  },
  {
    name: "public_claim",
    vkHash:
      "0x28b6210e8e760dc2a40b44a85f7252c6da67de4542de93fe8facea08b4ade714",
  },
];
