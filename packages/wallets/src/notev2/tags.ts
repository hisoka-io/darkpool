// Capacity-word domain tags for note format v2: the top 8 bytes of keccak256(label). MUST match Noir
// circuits/v2/shared_v2/src/tags.nr.
export const TAG = {
  LEAF: 0xddaee50636190e9dn, // "hisoka.v2.leaf"
  OWNER: 0x4d3bcac56a0adbe2n, // "hisoka.v2.owner"
  NF: 0x22c86df82a7a0ceen, // "hisoka.v2.nf"
  PSI: 0xc7496539f1eda418n, // "hisoka.v2.psi"
  ENC: 0x88d76369f45c8f3cn, // "hisoka.v2.enc"
  WRAP: 0xdd0202ce10b5cce7n, // "hisoka.v2.wrap"
  RULE: 0x67f772f8047896c2n, // "hisoka.v2.rule"
  MSG_WITHDRAW: 0x4cb1956973735754n, // "hisoka.v2.msg.withdraw"
  MSG_TRANSFER: 0x3e3b36879d5da013n, // "hisoka.v2.msg.transfer"
  MSG_JOIN: 0xd8f9b548f113319bn, // "hisoka.v2.msg.join"
  MSG_SPLIT: 0xb14cb2f2166af0can, // "hisoka.v2.msg.split"
  CLAIM: 0xa7291477578bf31an, // "hisoka.v2.claim"
  MSG_CLAIM: 0xa20459023e28d8fcn, // "hisoka.v2.msg.claim"
  KEYSTORE: 0x03b7d6d6d31e9da1n, // "hisoka.v2.keystore"
  TREE_ROLLOVER: 0x50f185f66f42c068n, // "hisoka.v2.tree.rollover"
} as const;

export type TagName = keyof typeof TAG;

export const TAG_LABELS: Record<TagName, string> = {
  LEAF: "hisoka.v2.leaf",
  OWNER: "hisoka.v2.owner",
  NF: "hisoka.v2.nf",
  PSI: "hisoka.v2.psi",
  ENC: "hisoka.v2.enc",
  WRAP: "hisoka.v2.wrap",
  RULE: "hisoka.v2.rule",
  MSG_WITHDRAW: "hisoka.v2.msg.withdraw",
  MSG_TRANSFER: "hisoka.v2.msg.transfer",
  MSG_JOIN: "hisoka.v2.msg.join",
  MSG_SPLIT: "hisoka.v2.msg.split",
  CLAIM: "hisoka.v2.claim",
  MSG_CLAIM: "hisoka.v2.msg.claim",
  KEYSTORE: "hisoka.v2.keystore",
  TREE_ROLLOVER: "hisoka.v2.tree.rollover",
};

// FROST-GRUMPKIN-POSEIDON2-v1 challenge domain: keccak256("hisoka.frost.grumpkin.v1") mod BN254 Fr.
export const SCHNORR_DOMAIN =
  0x139e8d498ce9b957f9d6934dac8fd33d1a1d034092cd901442a6245269f014f2n;
