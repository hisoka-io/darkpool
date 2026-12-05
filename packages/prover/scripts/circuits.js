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
      "0x076cd6dda61ef98b156823ed230fbcb16f11abf543d18bab162c7fbfcad338a1",
  },
  {
    name: "withdraw",
    vkHash:
      "0x06fc59badbc4879803416f1be503432b44cb5af1021c525f7b0c929d30213298",
  },
  {
    name: "transfer",
    vkHash:
      "0x10c94d4fac6f07fca9316750cfc125e47b2080fc1cd4337c15c0464664928797",
  },
  {
    name: "split",
    vkHash:
      "0x1a2454687ddafba0d79c1b479effb1be71d53e2eeb41550793c4de7e2fb5234e",
  },
  {
    name: "join",
    vkHash:
      "0x035236ef0553c15a10b7a3610be5bed399c4f0875278ba9b43b9aecc8a45a200",
  },
  {
    name: "posting",
    vkHash:
      "0x229182e00181d7f2ce631cfa964ec37a058673ffca3ebafc99c37a6f91da595b",
  },
];

// Keystore mutations: compiled and VK-pinned (evm, --optimized VK_HASH); their verifiers land with the Keystore
// deployment.
export const KEYSTORE_PINS = [
  {
    name: "keystore_register",
    vkHash:
      "0x1ab743392592614a8c73727b46c909166643cd77a54abd87d69f184ead1a472d",
  },
  {
    name: "keystore_rotate",
    vkHash:
      "0x0579e383840ff339aed427b595db2dd512475df924959caddf4174dadb8ae97b",
  },
];
