// MUST match Noir keystore/keystore_lib/src/lib.nr byte-for-byte; domains are keccak256(label) % BN254_Fr.

export const KS_DEPTH = 20;

/** Seconds from a schedule to the moment the scheduled key becomes the only spend key (48 h). */
export const ROTATION_DELAY = 172_800n;

export const KeystoreOp = {
  Schedule: 0,
  Recover: 1,
  Cancel: 2,
  SetRecovery: 3,
} as const;
export type KeystoreOp = (typeof KeystoreOp)[keyof typeof KeystoreOp];

/** keccak256("hisoka.keystore.leaf.v1"). */
export const LEAF_DOMAIN =
  0x1dd4a26f320b4823ba18f53f65b2f7403515646acbcbcfd7dab02ae9c5e02ea6n;
/** keccak256("hisoka.keystore.account.v1"). */
export const ACCOUNT_DOMAIN =
  0x22ccdfb7169d70e89a0a03af0e0e717aebd16131ab8208e51e7f4cab0d36b4c2n;
/** keccak256("hisoka.keystore.key.v1"). */
export const KEY_DOMAIN =
  0x114b6f8f65f7f9802fa3c8ba626b5ba25f72e5e2d8abc32116d7547d50fa96f4n;
/** keccak256("hisoka.keystore.recovery.v1"). */
export const RECOVERY_DOMAIN =
  0x0442cf5bf3c12039c37817106e0a8360595e4f1c18b8b2e5e1c830d3c1df2766n;
/** keccak256("hisoka.frost.action.keystore.v1"). */
export const ACTION_KEYSTORE =
  0x01fc4342136c031cd386ffaca5f6a708aeec04ef46696b72876a65b02033b6dfn;
/** keccak256("hisoka.owner.account.v1"): the account kind of the typed owner slot. */
export const OWNER_ACCOUNT_DOMAIN =
  0x256997a33bd7735f85417dbc515afffc2b2ca3727ced65f47539d28e0f3c4ae8n;

/** Root of the empty tree: z_0 = 0, z_{i+1} = Poseidon2([z_i, z_i, i]), EMPTY_ROOT = z_20. */
export const EMPTY_ROOT =
  0x16c0adee9d5bf5bf207a2a661b1e17b61c21079db759db2db4981ceeffc711e4n;

export const BN254_FR =
  21888242871839275222246405745257275088548364400416034343698204186575808495617n;

export const U64_MAX = (1n << 64n) - 1n;
