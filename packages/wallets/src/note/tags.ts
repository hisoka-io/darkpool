// Capacity-word domain tags of the note format: the top 8 bytes of keccak256(label). MUST match Noir
// circuits/shared/src/tags.nr.
export const TAG = {
  CORE: 0xa9d4f7b128b7a98an, // "hisoka.howl.core"
  LEAF: 0x450c025ae6a1c343n, // "hisoka.howl.leaf"
  OWNER: 0x665812e0bacdba9an, // "hisoka.howl.owner"
  HANDLE: 0x4577f17b553a6373n, // "hisoka.howl.owner.handle"
  OWNER_ACCOUNT: 0x1872ffb67dc742d1n, // "hisoka.howl.owner.account"
  RECOVERY: 0x5e73e7b8605f2c29n, // "hisoka.howl.recovery"
  OWNER_AUTHORITY: 0x321263f55cacb2d1n, // "hisoka.howl.owner.authority"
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
  MSG_SWAP_INTENT: 0x8d0bbed9775fd80an, // "hisoka.howl.msg.swap.intent"
  MSG_SWAP_SETTLE: 0xbaa610781018afdan, // "hisoka.howl.msg.swap.settle"
  SWAP_TERMS: 0xc06902ff971c45f0n, // "hisoka.howl.swap.terms"
  KEYSTORE: 0x9fa29e27d12b83d3n, // "hisoka.howl.keystore"
  TREE_ROLLOVER: 0xbfc2872d8c7a7a87n, // "hisoka.howl.tree.rollover"
  KS_ACCOUNT: 0xd926b887a7deee12n, // "hisoka.keystore.account"
  KS_KEY: 0xf84bee3bae687162n, // "hisoka.keystore.key"
  KS_RECOVERY: 0x8661e8681e71af35n, // "hisoka.keystore.recovery"
  KS_LEAF: 0x37b307f3a336d4d7n, // "hisoka.keystore.leaf"
  MSG_KEYSTORE: 0x1a54c96f63ad84e3n, // "hisoka.keystore.msg"
} as const;

export type TagName = keyof typeof TAG;

export const TAG_LABELS: Record<TagName, string> = {
  CORE: "hisoka.howl.core",
  LEAF: "hisoka.howl.leaf",
  OWNER: "hisoka.howl.owner",
  HANDLE: "hisoka.howl.owner.handle",
  OWNER_ACCOUNT: "hisoka.howl.owner.account",
  RECOVERY: "hisoka.howl.recovery",
  OWNER_AUTHORITY: "hisoka.howl.owner.authority",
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
  MSG_SWAP_INTENT: "hisoka.howl.msg.swap.intent",
  MSG_SWAP_SETTLE: "hisoka.howl.msg.swap.settle",
  SWAP_TERMS: "hisoka.howl.swap.terms",
  KEYSTORE: "hisoka.howl.keystore",
  TREE_ROLLOVER: "hisoka.howl.tree.rollover",
  KS_ACCOUNT: "hisoka.keystore.account",
  KS_KEY: "hisoka.keystore.key",
  KS_RECOVERY: "hisoka.keystore.recovery",
  KS_LEAF: "hisoka.keystore.leaf",
  MSG_KEYSTORE: "hisoka.keystore.msg",
};

// FROST-GRUMPKIN-POSEIDON2-v1 challenge domain: keccak256("hisoka.frost.grumpkin") mod BN254 Fr.
export const SCHNORR_DOMAIN =
  0x1aed2865f0df5d7c4317dd156de4b3a2a106b6068226a33f8a762d135fd0e932n;
