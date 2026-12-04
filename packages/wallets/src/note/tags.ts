// Capacity-word domain tags of the note format: the top 8 bytes of keccak256(label). MUST match Noir
// circuits/shared/src/tags.nr.
export const TAG = {
  CORE: 0xa9d4f7b128b7a98an, // "hisoka.howl.core"
  LEAF: 0x450c025ae6a1c343n, // "hisoka.howl.leaf"
  OWNER: 0x665812e0bacdba9an, // "hisoka.howl.owner"
  NF: 0xf70de79c250c01e8n, // "hisoka.howl.nf"
  PSI: 0x210fd2280b370d7en, // "hisoka.howl.psi"
  ENC: 0x92ce6d9c6c1cfd4an, // "hisoka.howl.enc"
  ENC_CORE: 0xde4becf84a2bbd78n, // "hisoka.howl.enc.core"
  OUT: 0x72906650fa9146edn, // "hisoka.howl.out"
  WRAP: 0xca6ffa3c88fc3286n, // "hisoka.howl.wrap"
  RULE: 0x615ec4df74acccddn, // "hisoka.howl.rule"
  MSG_WITHDRAW: 0x313f6ed0970287c4n, // "hisoka.howl.msg.withdraw"
  MSG_TRANSFER: 0x27393155388e0b0fn, // "hisoka.howl.msg.transfer"
  MSG_JOIN: 0x8743ab6d1ae821ban, // "hisoka.howl.msg.join"
  MSG_SPLIT: 0xca3ae47ef40f9257n, // "hisoka.howl.msg.split"
  CLAIM: 0xad636316b5a4802en, // "hisoka.howl.claim"
  MSG_CLAIM: 0x99bc4cca9a8226bfn, // "hisoka.howl.msg.claim"
  KEYSTORE: 0x9fa29e27d12b83d3n, // "hisoka.howl.keystore"
  TREE_ROLLOVER: 0xbfc2872d8c7a7a87n, // "hisoka.howl.tree.rollover"
} as const;

export type TagName = keyof typeof TAG;

export const TAG_LABELS: Record<TagName, string> = {
  CORE: "hisoka.howl.core",
  LEAF: "hisoka.howl.leaf",
  OWNER: "hisoka.howl.owner",
  NF: "hisoka.howl.nf",
  PSI: "hisoka.howl.psi",
  ENC: "hisoka.howl.enc",
  ENC_CORE: "hisoka.howl.enc.core",
  OUT: "hisoka.howl.out",
  WRAP: "hisoka.howl.wrap",
  RULE: "hisoka.howl.rule",
  MSG_WITHDRAW: "hisoka.howl.msg.withdraw",
  MSG_TRANSFER: "hisoka.howl.msg.transfer",
  MSG_JOIN: "hisoka.howl.msg.join",
  MSG_SPLIT: "hisoka.howl.msg.split",
  CLAIM: "hisoka.howl.claim",
  MSG_CLAIM: "hisoka.howl.msg.claim",
  KEYSTORE: "hisoka.howl.keystore",
  TREE_ROLLOVER: "hisoka.howl.tree.rollover",
};

// FROST-GRUMPKIN-POSEIDON2-v1 challenge domain: keccak256("hisoka.frost.grumpkin") mod BN254 Fr.
export const SCHNORR_DOMAIN =
  0x1aed2865f0df5d7c4317dd156de4b3a2a106b6068226a33f8a762d135fd0e932n;
