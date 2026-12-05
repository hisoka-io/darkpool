// Keep in step with circuits/Nargo.toml members and the CIRCUIT_* ids in DarkPool.sol.
export const CIRCUITS = [];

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
export const KEYSTORE_CIRCUITS = [];

// Note circuits: compiled and VK-pinned (evm, --optimized VK_HASH); no verifier is committed for them.
export const NOTE_CIRCUITS = [
  {
    name: "deposit",
    vkHash:
      "0x1569dfd64f2f30c59ec0f997e80df420162c949c01d4f6d71b57af7e7c840f5e",
  },
  {
    name: "withdraw",
    vkHash:
      "0x0e82e2a60c021c35e290ec038da500f23baeed025f868a0dd1a3cafadc05c226",
  },
  {
    name: "transfer",
    vkHash:
      "0x0c41c5cee4a1a3e2c75c57c274b7594a3dbab3ccca32a4bcff8534ddf4331d5e",
  },
  {
    name: "split",
    vkHash:
      "0x0221dd861664012bbd5dfb23db0043ed4fa1edf95b05fa09d946ec4964948cd6",
  },
  {
    name: "join",
    vkHash:
      "0x05baed4e4d71bb9c18fa725aa71310d56c5205f0bdd139efdef3173d3f670833",
  },
  {
    name: "posting",
    vkHash:
      "0x0c003ae0f49439ceae758cccd5bbbb14b9cc4ece3b08860340017daa65a4c435",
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
