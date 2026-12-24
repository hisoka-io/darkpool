// SPDX-License-Identifier: Apache-2.0
// Bigint model of the Kage side statement: one trader's half of a swap. It builds the input signals of KageSide for
// an honest trader or for a cheater who breaks one rule and recomputes everything after it, and the 34 statement
// words that witness stands for.
import { NOTE_VERSION } from "./note";
import {
  G,
  IDENTITY,
  inv,
  mod,
  mul,
  N,
  OFFSET,
  permute,
  type Point,
  R,
  scalarWord,
  sign,
  sponge,
  wordBits,
} from "./schnorr";

export type Signals = { [signal: string]: bigint | bigint[] };

/** Capacity-word tags: the first 8 bytes of keccak256 of each label. */
export const TAG = {
  core: 0xa9d4f7b128b7a98an, // hisoka.howl.core
  leaf: 0x450c025ae6a1c343n, // hisoka.howl.leaf
  owner: 0x665812e0bacdba9an, // hisoka.howl.owner
  handle: 0x4577f17b553a6373n, // hisoka.howl.owner.handle
  ownerAccount: 0x1872ffb67dc742d1n, // hisoka.howl.owner.account
  nf: 0xf70de79c250c01e8n, // hisoka.howl.nf
  psi: 0x210fd2280b370d7en, // hisoka.howl.psi
  wrap: 0xca6ffa3c88fc3286n, // hisoka.howl.wrap
  enc: 0x92ce6d9c6c1cfd4an, // hisoka.howl.enc
  ksAccount: 0xd926b887a7deee12n, // hisoka.keystore.account
  ksKey: 0xf84bee3bae687162n, // hisoka.keystore.key
  ksLeaf: 0x37b307f3a336d4d7n, // hisoka.keystore.leaf
  swapLeg: 0xe097b4267f60e501n, // hisoka.howl.swap.leg
  msgSwapSide: 0xace46c4a768ee045n, // hisoka.howl.msg.swap.side
} as const;

export const TREE_DEPTH = 32;
export const KS_DEPTH = 20;
export const PAYMENT_PARENTS = 1n << 64n;

const ct = (name: string): string[] =>
  [0, 1, 2, 3, 4].map((i) => `${name}_ct[${i}]`);
/** The statement words in order, by their signal names. */
export const WORDS: readonly string[] = [
  "bound_params_hash",
  "time_word",
  "ks_root",
  "hook_root",
  "compliance_pubkey_x",
  "compliance_pubkey_y",
  "nullifier",
  "root",
  "give_leg",
  "want_leg",
  "partner",
  "fee_tag",
  "fee_cek_wrap",
  "change_leaf",
  "change_eph_x",
  ...ct("change"),
  "received_leaf",
  "received_eph_x",
  ...ct("received"),
  "fee_leaf",
  "fee_eph_x",
  ...ct("fee"),
];
export const WORD_AT: { readonly [name: string]: number } = Object.fromEntries(
  WORDS.map((w, i) => [w, i]),
);

export interface Note {
  noteVersion: bigint;
  assetId: bigint;
  noteType: bigint;
  conditionsHash: bigint;
  value: bigint;
  owner: bigint;
  psi: bigint;
  parents: bigint;
  cMintX: bigint;
}

export const noteWords = (n: Note): bigint[] => [
  n.noteVersion,
  n.assetId,
  n.noteType,
  n.conditionsHash,
  n.value,
  n.owner,
  n.psi,
  n.parents,
  n.cMintX,
];
export const core = (n: Note): bigint =>
  sponge(TAG.core, [
    n.noteVersion,
    n.noteType,
    n.conditionsHash,
    n.owner,
    n.psi,
    n.parents,
    n.cMintX,
  ]);
export const leaf = (n: Note): bigint =>
  sponge(TAG.leaf, [core(n), n.assetId, n.value]);
export const head = (n: Note, nkX: bigint): bigint[] => [
  mod(n.assetId + (n.noteType << 232n) + (n.noteVersion << 240n)),
  mod(n.value + (n.parents << 128n)),
  n.conditionsHash,
  n.owner,
  nkX,
];

/** ct[i] = words[i] + keystream word i of the state [cek, seed, 0, tag], permuted before every third word. */
export function encrypt(
  tag: bigint,
  cek: bigint,
  seed: bigint,
  words: readonly bigint[],
): bigint[] {
  let state = [cek, seed, 0n, tag];
  return words.map((w, i) => {
    if (i % 3 === 0) state = permute(state);
    return mod(w + state[i % 3]);
  });
}

const node = (
  index: bigint,
  level: number,
  cur: bigint,
  sibling: bigint,
): bigint =>
  sponge(
    0n,
    (index >> BigInt(level)) & 1n
      ? [sibling, cur, BigInt(level)]
      : [cur, sibling, BigInt(level)],
  );

/** Root of the lean note tree: an empty sibling passes the node up unhashed and has no right child beside it. */
export function leanRoot(
  leafWord: bigint,
  index: bigint,
  path: readonly bigint[],
): bigint {
  return path.reduce((cur, sibling, level) => {
    if (sibling !== 0n) return node(index, level, cur, sibling);
    if ((index >> BigInt(level)) & 1n)
      throw new RangeError(
        `level ${level}: a right child beside an empty sibling has no witness`,
      );
    return cur;
  }, leafWord);
}

/** Root of the keystore tree: every level hashes. */
export const sparseRoot = (
  leafWord: bigint,
  slot: bigint,
  path: readonly bigint[],
): bigint =>
  path.reduce(
    (cur, sibling, level) => node(slot, level, cur, sibling),
    leafWord,
  );

export const keyOwner = (akX: bigint, nkX: bigint, ownerTag: bigint): bigint =>
  sponge(TAG.owner, [akX, nkX, ownerTag]);
export const handle = (accountId: bigint, blind: bigint): bigint =>
  sponge(TAG.handle, [accountId, blind]);
export const accountOwner = (
  handleWord: bigint,
  nkX: bigint,
  ownerTag: bigint,
): bigint => sponge(TAG.ownerAccount, [handleWord, nkX, ownerTag]);
export const leg = (asset: bigint, value: bigint, salt: bigint): bigint =>
  sponge(TAG.swapLeg, [asset, value, salt]);

/** [2^251 + 1 + u]p for the word u of scalar s, as the circuit multiplies: the integer is not reduced, so p may lie outside the subgroup. */
export const wordMul = (s: bigint, p: Point): Point =>
  mul(OFFSET + scalarWord(s), p);
export const scalarBits = (s: bigint): bigint[] => wordBits(scalarWord(s));

const EIGHTH = inv(8n, N);
/** The witness q with [8]q = p for p of prime order; (0, 0), the unused key of an account, gets the identity. */
export const eighth = (p: Point): Point =>
  p[0] === 0n && p[1] === 0n ? IDENTITY : mul(EIGHTH, p);

/** Word i of the test stream of `seed`. */
export const draw = (seed: bigint, i: number): bigint =>
  sponge(0n, [seed, BigInt(i)]);
const drawScalar = (seed: bigint, i: number): bigint =>
  1n + (draw(seed, i) % (N - 1n));

/** One trader's half of a swap. Two sides of one swap share complianceSecret and salt and mirror asset and amounts. */
export interface Deal {
  /** draws every key, blind and tree word of this trader. */
  seed: bigint;
  /** the spender is a keystore account, not a bare key. */
  account: boolean;
  /** the fee payee is a keystore account. */
  payeeAccount: boolean;
  complianceSecret: bigint;
  asset: bigint;
  wantAsset: bigint;
  /** value of the input note. */
  held: bigint;
  give: bigint;
  fee: bigint;
  got: bigint;
  salt: bigint;
  partner: bigint;
}

export const MESSAGE_WORDS = [
  "nullifier",
  "change_leaf",
  "received_leaf",
  "fee_leaf",
  "fee_tag",
  "give_leg",
  "want_leg",
  "partner",
  "bound_params_hash",
] as const;
export type MessageWord = (typeof MESSAGE_WORDS)[number];

/** What a cheater changes. Everything downstream of a change is recomputed as an honest prover would. */
export interface Cheat {
  /** compliance key of the statement and of the three mints; the input note stays under the honest key. */
  key?: Point;
  /** point the input note is opened under. */
  cMint?: Point;
  /** fields written over a note before it is hashed. */
  noteIn?: Partial<Note>;
  change?: Partial<Note>;
  received?: Partial<Note>;
  fee?: Partial<Note>;
  giveValue?: bigint;
  changeEph?: bigint;
  receivedEph?: bigint;
  feeEph?: bigint;
  /** what a published leg commits to when that is not the note's own word. */
  giveLeg?: { asset?: bigint; value?: bigint };
  wantLeg?: { asset?: bigint; value?: bigint };
  /** added to the published and signed nullifier. */
  nullifierShift?: bigint;
  /** word the nullifier is hashed from in place of the shared secret. */
  sharedX?: bigint;
  /** secret key that signs in place of the spender's. */
  signer?: bigint;
  /** words the signed message carries in place of the published ones. */
  signed?: { [word in MessageWord]?: bigint };
}

export interface Side {
  input: Signals;
  /** the 34 statement words in order. */
  public: bigint[];
  message: bigint;
}

const INDEX = 4n;
const USED_LEVELS = 12;
const NOW = 1_900_000_000n;
const ROOT_AGE = 3600n;
const SLOT = 777n;
const HOOK_ROOT = 0x40bn;

export function side(deal: Deal, cheat: Cheat = {}): Side {
  const s = deal.seed;
  const ask = drawScalar(s, 0);
  const nk = drawScalar(s, 1);
  const nonce = drawScalar(s, 2);
  const ak = mul(ask, G);
  const nkX = mul(nk, G)[0];
  const ownerTag = draw(s, 3);
  const boundParamsHash = draw(s, 4);
  const honestKey = mul(deal.complianceSecret, G);
  const key = cheat.key ?? honestKey;
  const cMint = cheat.cMint ?? honestKey;

  const accSecret = draw(s, 5);
  const blind = draw(s, 6);
  const accountId = sponge(TAG.ksAccount, [
    deal.account ? SLOT : 0n,
    deal.account ? accSecret : 0n,
  ]);
  const ksPath = Array.from({ length: KS_DEPTH }, (_, i) =>
    deal.account ? draw(s, 100 + i) : 0n,
  );
  const ksLeaf = deal.account
    ? [accountId, 1n, sponge(TAG.ksKey, [accountId, ak[0], ak[1]]), 0n, 0n, 0n]
    : [0n, 0n, 0n, 0n, 0n, 0n];
  const ksRoot = deal.account
    ? sparseRoot(sponge(TAG.ksLeaf, ksLeaf), SLOT, ksPath)
    : 0n;
  const selfOwner = (b: bigint): bigint =>
    deal.account
      ? accountOwner(handle(accountId, b), nkX, ownerTag)
      : keyOwner(ak[0], nkX, ownerTag);

  const noteIn: Note = {
    noteVersion: NOTE_VERSION,
    assetId: deal.asset,
    noteType: 0n,
    conditionsHash: 0n,
    value: deal.held,
    owner: selfOwner(deal.account ? blind : 0n),
    psi: draw(s, 7),
    parents: 0n,
    cMintX: honestKey[0],
    ...cheat.noteIn,
  };
  const path = Array.from({ length: TREE_DEPTH }, (_, i) =>
    i < USED_LEVELS ? draw(s, 200 + i) : 0n,
  );
  const root = leanRoot(leaf(noteIn), INDEX, path);
  const nullifier = mod(
    sponge(TAG.nf, [
      cheat.sharedX ?? wordMul(nk, cMint)[0],
      noteIn.psi,
      INDEX,
    ]) + (cheat.nullifierShift ?? 0n),
  );

  const payeeAk: Point = deal.payeeAccount
    ? [0n, 0n]
    : mul(drawScalar(s, 8), G);
  const payeeNkX = mul(drawScalar(s, 9), G)[0];
  const payeeView = mul(drawScalar(s, 10), G);
  const payeeOwnerTag = draw(s, 11);
  const payeeHandle = deal.payeeAccount ? handle(draw(s, 12), draw(s, 13)) : 0n;
  const payeeOwner = deal.payeeAccount
    ? accountOwner(payeeHandle, payeeNkX, payeeOwnerTag)
    : keyOwner(payeeAk[0], payeeNkX, payeeOwnerTag);

  const giveValue = cheat.giveValue ?? deal.give;
  const changeBlind = draw(s, 14);
  const receivedBlind = draw(s, 15);
  const mint = (
    eph: bigint,
    fields: Pick<Note, "assetId" | "value" | "owner" | "parents">,
    edit: Partial<Note> | undefined,
    ownerNkX: bigint,
  ) => {
    const cek = wordMul(eph, key)[0];
    const note: Note = {
      noteVersion: NOTE_VERSION,
      noteType: 0n,
      conditionsHash: 0n,
      psi: sponge(TAG.psi, [cek]),
      cMintX: key[0],
      ...fields,
      ...edit,
    };
    const at = leaf(note);
    return {
      note,
      eph,
      cek,
      leaf: at,
      words: [
        at,
        wordMul(eph, G)[0],
        ...encrypt(TAG.enc, cek, at, head(note, ownerNkX)),
      ],
    };
  };
  const change = mint(
    cheat.changeEph ?? drawScalar(s, 16),
    {
      assetId: deal.asset,
      value: mod(deal.held - deal.fee - giveValue),
      owner: selfOwner(changeBlind),
      parents: INDEX,
    },
    cheat.change,
    nkX,
  );
  const received = mint(
    cheat.receivedEph ?? drawScalar(s, 17),
    {
      assetId: deal.wantAsset,
      value: deal.got,
      owner: selfOwner(receivedBlind),
      parents: INDEX,
    },
    cheat.received,
    nkX,
  );
  const fee = mint(
    cheat.feeEph ?? drawScalar(s, 18),
    {
      assetId: deal.asset,
      value: deal.fee,
      owner: payeeOwner,
      parents: PAYMENT_PARENTS,
    },
    cheat.fee,
    payeeNkX,
  );
  const feeCekWrap = mod(
    fee.cek + sponge(TAG.wrap, [wordMul(fee.eph, payeeView)[0]]),
  );

  const giveLeg = leg(
    cheat.giveLeg?.asset ?? noteIn.assetId,
    cheat.giveLeg?.value ?? giveValue,
    deal.salt,
  );
  const wantLeg = leg(
    cheat.wantLeg?.asset ?? received.note.assetId,
    cheat.wantLeg?.value ?? received.note.value,
    deal.salt,
  );

  const published: { [word in MessageWord]: bigint } = {
    nullifier,
    change_leaf: change.leaf,
    received_leaf: received.leaf,
    fee_leaf: fee.leaf,
    fee_tag: payeeView[0],
    give_leg: giveLeg,
    want_leg: wantLeg,
    partner: deal.partner,
    bound_params_hash: boundParamsHash,
  };
  const message = sponge(
    TAG.msgSwapSide,
    MESSAGE_WORDS.map((w) => cheat.signed?.[w] ?? published[w]),
  );
  const signature = sign(cheat.signer ?? ask, nonce, message);

  const timeWord = NOW + ((NOW - ROOT_AGE) << 64n);
  const input: Signals = {
    bound_params_hash_in: boundParamsHash,
    time_word_in: timeWord,
    ks_root_in: ksRoot,
    hook_root_in: HOOK_ROOT,
    compliance_pubkey_x_in: key[0],
    compliance_pubkey_y_in: key[1],
    compliance_pk_eighth: [...eighth(key)],
    partner_in: deal.partner,
    note_in: noteWords(noteIn),
    ak: [...ak],
    ak_eighth: [...eighth(ak)],
    nk_bits: scalarBits(nk),
    owner_tag: ownerTag,
    keystore_is_account: deal.account ? 1n : 0n,
    keystore_slot: deal.account ? SLOT : 0n,
    keystore_acc_secret: deal.account ? accSecret : 0n,
    keystore_blind: deal.account ? blind : 0n,
    keystore_leaf: ksLeaf,
    keystore_path: ksPath,
    c_mint: [...cMint],
    c_mint_eighth: [...eighth(cMint)],
    index_in: INDEX,
    path_in: path,
    sig_r: [...signature.sigR],
    sig_z_bits: scalarBits(signature.z),
    give_value: giveValue,
    salt: deal.salt,
    change_note: noteWords(change.note),
    change_eph_bits: scalarBits(change.eph),
    change_blind: changeBlind,
    received_note: noteWords(received.note),
    received_eph_bits: scalarBits(received.eph),
    received_blind: receivedBlind,
    fee_note: noteWords(fee.note),
    fee_eph_bits: scalarBits(fee.eph),
    payee_is_account: deal.payeeAccount ? 1n : 0n,
    payee_ak: [...payeeAk],
    payee_ak_eighth: [...eighth(payeeAk)],
    payee_handle: payeeHandle,
    payee_nk_x: payeeNkX,
    payee_owner_tag: payeeOwnerTag,
    payee_view: [...payeeView],
    payee_view_eighth: [...eighth(payeeView)],
  };
  const words = [
    boundParamsHash,
    timeWord,
    ksRoot,
    HOOK_ROOT,
    key[0],
    key[1],
    nullifier,
    root,
    giveLeg,
    wantLeg,
    deal.partner,
    payeeView[0],
    feeCekWrap,
    ...change.words,
    ...received.words,
    ...fee.words,
  ];
  if (words.length !== WORDS.length || words.some((w) => w < 0n || w >= R))
    throw new Error("the model built a statement that is not 34 field words");
  return { input, public: words, message };
}
