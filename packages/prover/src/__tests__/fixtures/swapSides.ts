// One swap, both sides, built with the wallet primitives: the taker (key owner) gives 58 of ASSET from 100 at leaf 0,
// pays a fee of 2 and receives 50 of WANT; the maker (keystore account) gives 50 of WANT from 80 at leaf 1, pays a
// fee of 3 and receives 58 of ASSET. Both fees go to one solver. `words` is what each side's proof must state.
import { Fr } from "@hisoka/wallets";
import {
  type AffinePoint,
  type Note,
  NOTE_VERSION,
  PARENTS_HIDDEN,
  accountOwner,
  addressHandle,
  ecdhX,
  encryptWords,
  fixedBase,
  keyOwner,
  noteLeaf,
  nullifier,
  packParents,
  psiFromCek,
  schnorrSign,
  selfPlaintext,
  taggedHash,
  wrapCek,
} from "@hisoka/wallets/note";
import {
  KS_DEPTH,
  accountId,
  keyCommit,
  leafHash,
  rootFromPath,
} from "@hisoka/wallets/keystore";
import { KEY_OWNER_KEYSTORE, type SpendKeystore } from "../../notes.js";
import type {
  SwapFee,
  SwapOutput,
  SwapSideInputs,
} from "../../provers/kage/types.js";

// First 8 bytes of keccak256 of the label.
export const SWAP_LEG = 0xe097b4267f60e501n; // "hisoka.howl.swap.leg"
export const MSG_SWAP_SIDE = 0xace46c4a768ee045n; // "hisoka.howl.msg.swap.side"

export const ASSET = 0x11234567890123456789012345678901234567890n;
export const WANT = 0x2bcdefabcdefabcdefabcdefabcdefabcdefabcdn;
export const SALT = 0x5a17an;
const COMPLIANCE_SECRET = 0x0c0ffeen;
const TAKER_TIME = 0x713fa4f000000000713fb300n;
const TREE_DEPTH = 32;
const ACCOUNT_SLOT = 777n;
const ACCOUNT_SECRET = 0x0a11ce5ec2e7n;
const SOLVER = { ask: 5n, nk: 0x5e1n, view: 0x71e5n, tag: 0x5e0004n };

const hash = async (tag: bigint, words: readonly bigint[]): Promise<bigint> =>
  (
    await taggedHash(
      tag,
      words.map((w) => new Fr(w)),
    )
  ).toBigInt();

const word = (v: bigint): string => `0x${v.toString(16).padStart(64, "0")}`;

interface Trader {
  ask: bigint;
  nk: bigint;
  tag: bigint;
  keystore: SpendKeystore;
  ksRoot: bigint;
  ownerOf: (blind: bigint) => Promise<bigint>;
  assetId: bigint;
  holds: bigint;
  psi: bigint;
  index: bigint;
}

interface Terms {
  give: bigint;
  fee: bigint;
  receive: { assetId: bigint; value: bigint };
  bound: bigint;
  timeWord: bigint;
  hookRoot: bigint;
  ephs: readonly [bigint, bigint, bigint];
  nonce: bigint;
}

export interface SwapSideFixture {
  inputs: SwapSideInputs;
  words: string[];
  nullifier: bigint;
}

async function keyTrader(
  ask: bigint,
  nk: bigint,
  tag: bigint,
): Promise<Pick<Trader, "ask" | "nk" | "tag" | "keystore" | "ownerOf">> {
  const owner = await keyOwner(
    await fixedBase(ask),
    (await fixedBase(nk)).x,
    tag,
  );
  return {
    ask,
    nk,
    tag,
    keystore: KEY_OWNER_KEYSTORE,
    ownerOf: () => Promise.resolve(owner),
  };
}

async function accountTrader(
  ask: bigint,
  nk: bigint,
  tag: bigint,
): Promise<Omit<Trader, "assetId" | "holds" | "psi" | "index">> {
  const id = await accountId(ACCOUNT_SLOT, ACCOUNT_SECRET);
  const nkX = (await fixedBase(nk)).x;
  const leaf = {
    accountId: id,
    version: 1n,
    spendCommit: await keyCommit(id, await fixedBase(ask)),
    recoveryCommit: 0n,
    pendingCommit: 0n,
    pendingEta: 0n,
  };
  const path = Array.from({ length: KS_DEPTH }, (_, i) => BigInt(1000 + i));
  return {
    ask,
    nk,
    tag,
    keystore: {
      isAccount: true,
      slot: ACCOUNT_SLOT,
      accSecret: ACCOUNT_SECRET,
      blind: 0xb1n,
      leaf,
      path,
    },
    ksRoot: await rootFromPath(await leafHash(leaf), ACCOUNT_SLOT, path),
    ownerOf: async (blind) =>
      accountOwner(await addressHandle(id, blind), nkX, tag),
  };
}

async function mint(
  c: AffinePoint,
  eph: bigint,
  body: Pick<Note, "assetId" | "value" | "owner" | "parents">,
  nkX: bigint,
): Promise<{ note: Note; words: bigint[]; cek: bigint; leaf: bigint }> {
  const cek = await ecdhX(eph, c);
  const note: Note = {
    ...body,
    noteVersion: NOTE_VERSION,
    noteType: 0n,
    conditionsHash: 0n,
    psi: await psiFromCek(cek),
    cMintX: c.x,
  };
  const leaf = await noteLeaf(note);
  const ct = await encryptWords(cek, { leaf }, selfPlaintext(note, nkX));
  return { note, cek, leaf, words: [leaf, (await fixedBase(eph)).x, ...ct] };
}

const inputNote = async (c: AffinePoint, t: Trader): Promise<Note> => ({
  noteVersion: NOTE_VERSION,
  assetId: t.assetId,
  noteType: 0n,
  conditionsHash: 0n,
  value: t.holds,
  owner: await t.ownerOf(t.keystore.blind),
  psi: t.psi,
  parents: 0n,
  cMintX: c.x,
});

async function side(
  c: AffinePoint,
  t: Trader,
  terms: Terms,
  sibling: bigint,
  root: bigint,
  partner: bigint,
): Promise<SwapSideFixture> {
  const nkX = (await fixedBase(t.nk)).x;
  const self = async (
    eph: bigint,
    blind: bigint,
    assetId: bigint,
    value: bigint,
  ) => {
    const minted = await mint(
      c,
      eph,
      {
        assetId,
        value,
        owner: await t.ownerOf(blind),
        parents: packParents(t.index, 0n),
      },
      nkX,
    );
    const output: SwapOutput = { note: minted.note, eph, blind };
    return { ...minted, output };
  };
  const change = await self(
    terms.ephs[0],
    0xb2n,
    t.assetId,
    t.holds - terms.give - terms.fee,
  );
  const received = await self(
    terms.ephs[1],
    0xb3n,
    terms.receive.assetId,
    terms.receive.value,
  );
  const payeeAk = await fixedBase(SOLVER.ask);
  const payeeNkX = (await fixedBase(SOLVER.nk)).x;
  const payeeView = await fixedBase(SOLVER.view);
  const feeMint = await mint(
    c,
    terms.ephs[2],
    {
      assetId: t.assetId,
      value: terms.fee,
      owner: await keyOwner(payeeAk, payeeNkX, SOLVER.tag),
      parents: PARENTS_HIDDEN,
    },
    payeeNkX,
  );
  const fee: SwapFee = {
    note: feeMint.note,
    eph: terms.ephs[2],
    payeeIsAccount: false,
    payeeAk,
    payeeHandle: 0n,
    payeeNkX,
    payeeOwnerTag: SOLVER.tag,
    payeeView,
  };
  const nf = await nullifier(t.nk, c, t.psi, t.index);
  const giveLeg = await hash(SWAP_LEG, [t.assetId, terms.give, SALT]);
  const wantLeg = await hash(SWAP_LEG, [
    terms.receive.assetId,
    terms.receive.value,
    SALT,
  ]);
  const message = await hash(MSG_SWAP_SIDE, [
    nf,
    change.leaf,
    received.leaf,
    feeMint.leaf,
    payeeView.x,
    giveLeg,
    wantLeg,
    partner,
    terms.bound,
  ]);
  const path = Array.from({ length: TREE_DEPTH }, () => 0n);
  path[0] = sibling;
  const words = [
    terms.bound,
    terms.timeWord,
    t.ksRoot,
    terms.hookRoot,
    c.x,
    c.y,
    nf,
    root,
    giveLeg,
    wantLeg,
    partner,
    payeeView.x,
    await wrapCek(feeMint.cek, terms.ephs[2], payeeView),
    ...change.words,
    ...received.words,
    ...feeMint.words,
  ].map(word);
  return {
    words,
    nullifier: nf,
    inputs: {
      context: {
        boundParamsHash: terms.bound,
        timeWord: terms.timeWord,
        ksRoot: t.ksRoot,
        hookRoot: terms.hookRoot,
        compliancePk: c,
      },
      spend: {
        noteIn: await inputNote(c, t),
        ak: await fixedBase(t.ask),
        nk: t.nk,
        ownerTag: t.tag,
        keystore: t.keystore,
        cMint: c,
        index: t.index,
        path,
        signature: await schnorrSign(t.ask, terms.nonce, message),
      },
      giveValue: terms.give,
      salt: SALT,
      partner,
      change: change.output,
      received: received.output,
      fee,
    },
  };
}

export async function swapSides(): Promise<{
  taker: SwapSideFixture;
  maker: SwapSideFixture;
}> {
  const c = await fixedBase(COMPLIANCE_SECRET);
  const account = await accountTrader(2n, 21n, 0x5e0003n);
  const taker: Trader = {
    ...(await keyTrader(1n, 8n, 0x5e0001n)),
    ksRoot: account.ksRoot,
    assetId: ASSET,
    holds: 100n,
    psi: 0x0a11cen,
    index: 0n,
  };
  const maker: Trader = {
    ...account,
    assetId: WANT,
    holds: 80n,
    psi: 0x0b0b1en,
    index: 1n,
  };
  const takerLeaf = await noteLeaf(await inputNote(c, taker));
  const makerLeaf = await noteLeaf(await inputNote(c, maker));
  const root = await hash(0n, [takerLeaf, makerLeaf, 0n]);
  const takerSide = await side(
    c,
    taker,
    {
      give: 58n,
      fee: 2n,
      receive: { assetId: WANT, value: 50n },
      bound: 0x0b0an,
      timeWord: TAKER_TIME,
      hookRoot: 0x400an,
      ephs: [0x0e01n, 0x0e02n, 0x0e05n],
      nonce: 0x0d01n,
    },
    makerLeaf,
    root,
    0n,
  );
  // The maker proves a minute later and settles with this taker only.
  const makerSide = await side(
    c,
    maker,
    {
      give: 50n,
      fee: 3n,
      receive: { assetId: ASSET, value: 58n },
      bound: 0x0b0bn,
      timeWord: TAKER_TIME + 60n,
      hookRoot: 0x400bn,
      ephs: [0x0e04n, 0x0e03n, 0x0e06n],
      nonce: 0x1234567n,
    },
    takerLeaf,
    root,
    takerSide.nullifier,
  );
  return { taker: takerSide, maker: makerSide };
}
