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
      "0x17d1970a8f254a1a47655473da52fe99569ac828f9aff7258884f4c7e9e98985",
  },
  {
    name: "transfer",
    vkHash:
      "0x1c5e30352c661edbc8947ce931df51c8af8df1b65893a1390f0e8ca9d8378eee",
  },
  {
    name: "split",
    vkHash:
      "0x11c17c75fc2bcf425487f7902c90b09f748e3e2ac08d58b8de12fe85e8d4fd88",
  },
  {
    name: "join",
    vkHash:
      "0x03d64652185eec0bb39adb8599e7f47f171eb61a629cda7346c337bff97fb8b7",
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
      "0x25027a100cfc9681f1d860505b08f82e704cc93752b1db3017f61832167c558b",
  },
  {
    name: "keystore_rotate",
    vkHash:
      "0x215fe4b05de240b3ddd7750961d9bd99843dbb59ecfb44abd08ade32d506e80e",
  },
];
