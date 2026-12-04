// Keep in step with circuits/Nargo.toml members and the CIRCUIT_* ids in DarkPool.sol.
export const CIRCUITS = [
  { name: "deposit", verifier: "DepositVerifier.sol" },
  { name: "withdraw", verifier: "WithdrawVerifier.sol" },
  { name: "transfer", verifier: "TransferVerifier.sol" },
  { name: "join", verifier: "JoinVerifier.sol" },
  { name: "split", verifier: "SplitVerifier.sol" },
  { name: "public_claim", verifier: "PublicClaimVerifier.sol" },
  { name: "withdraw_multisig", verifier: "WithdrawMultisigVerifier.sol" },
  { name: "transfer_multisig", verifier: "TransferMultisigVerifier.sol" },
  { name: "split_multisig", verifier: "SplitMultisigVerifier.sol" },
  { name: "join_multisig", verifier: "JoinMultisigVerifier.sol" },
];

// swap_intent is inner-only; swap_settle's verifier needs native bb (bb.js WASM excludes recursion).
export const KAGE_CIRCUITS = [
  { name: "swap_intent", verifier: null },
  { name: "swap_settle", verifier: "KageVerifier.sol" },
];

// Keystore mutations, verified by the Keystore contract (not DarkPool).
export const KEYSTORE_CIRCUITS = [
  { name: "keystore_register", verifier: "KeystoreRegisterVerifier.sol" },
  { name: "keystore_rotate", verifier: "KeystoreRotateVerifier.sol" },
];

// Note format v2: compiled and VK-pinned (evm, --optimized VK_HASH); no verifier is deployed for them yet.
export const NOTE_V2_CIRCUITS = [
  {
    name: "deposit_v2",
    vkHash:
      "0x06c1d49826a505364c8d7935443d78a89b0d8afa57b0590b8c0f94bee4b7b0f6",
  },
  {
    name: "withdraw_v2",
    vkHash:
      "0x0da2467ffbfa113da1da724e15a7dcb90ebcb898c3c670adffc9c1888c3c845a",
  },
  {
    name: "transfer_v2",
    vkHash:
      "0x11f50b1ffb072e3d9e3b584c80ea9f871bea8ec0591c73fb43a64a289fbec090",
  },
  {
    name: "split_v2",
    vkHash:
      "0x1a5f68979495683b981d824d8829b2c6805c81055bd6eef623e8951480eef807",
  },
  {
    name: "join_v2",
    vkHash:
      "0x257a6435ed5086c86274873fffb88e7aba1c32789b8b0ae8ec76914e81271894",
  },
  {
    name: "public_claim_v2",
    vkHash:
      "0x2162ea3001e0b57932e2381596c641adcb60b213ca55bd3c986b01bad4372b54",
  },
];
