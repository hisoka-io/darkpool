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
      "0x28a0539568092c7e2109b10b5c3a00b5eaa2adba4b134bb9fda5a933b6f345de",
  },
  {
    name: "transfer",
    vkHash:
      "0x2b3e39171e922f43824dce4b0b7648236785e3f3038e6bc99ec5a9659767134f",
  },
  {
    name: "split",
    vkHash:
      "0x0aad000da3cdef83d338275a4e76f8c0250da766adae0443ac5db508782ff69e",
  },
  {
    name: "join",
    vkHash:
      "0x0379f93aab7275ecc58c28e9201832e7538e7cc041c77ee7cf7c15b243e130e0",
  },
  {
    name: "public_claim",
    vkHash:
      "0x28b6210e8e760dc2a40b44a85f7252c6da67de4542de93fe8facea08b4ade714",
  },
];
