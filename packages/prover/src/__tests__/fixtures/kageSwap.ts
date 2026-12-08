// The Kage swap of the Noir fixtures crate (circuits/fixtures/src/lib.nr), rebuilt with the wallet primitives: the
// taker (key owner, AK = G) gives 60 of ASSET from 100 at leaf 0 and receives 50 of SWAP_WANT; the maker (ask 2)
// gives 50 of SWAP_WANT from 80 at leaf 1 and receives 60 of ASSET. The same literals pin every word on both sides.
import {
  type AffinePoint,
  type Note,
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
  swapIntentMessage,
  swapSettleMessage,
  swapTerms,
  taggedHash,
} from "@hisoka/wallets/note";
import {
  KS_DEPTH,
  accountId,
  keyCommit,
  leafHash,
  rootFromPath,
} from "@hisoka/wallets/keystore";
import { Fr } from "@aztec/foundation/fields";
import type { SpendContext, SpendKeystore } from "../../notes.js";
import type {
  SwapIntentInputs,
  SwapIntentProof,
  SwapOutput,
  SwapSettleInputs,
  SwapSpend,
} from "../../provers/kage/types.js";

export const COMPLIANCE_SECRET = 0x0c0ffeen;
export const ASSET = 0x11234567890123456789012345678901234567890n;
export const SWAP_WANT = 0x2bcdefabcdefabcdefabcdefabcdefabcdefabcdn;
export const TIME_WORD = 0x713fa4f000000000713fb300n;
export const NOW = 1_900_000_000n;
// The maker proves a minute after the taker under the same root, with its own keystore root and hook root, so the
// settle words show whose spend context the pool checks for each party.
export const TAKER_HOOK_ROOT = 0x400an;
export const MAKER_TIME_WORD = TIME_WORD + 60n;
export const MAKER_KS_ROOT = 0x4b52n;
export const MAKER_HOOK_ROOT = 0x400bn;
export const TAKER_BOUND = 0x0b0an;
export const MAKER_BOUND = 0x0b0bn;
export const TAKER_MIN = 45n;
export const MAKER_MIN = 55n;
export const TAKER_SALT = 0x5a17an;
export const MAKER_SALT = 0x5a17bn;
const SPENDER_ASK = 1n;
const SPENDER_NK = 8n;
const MAKER_ASK = 2n;
const MAKER_NK = 21n;
const TAKER_PSI = 0x0a11cen;
const MAKER_PSI = 0x0b0b1en;
const TAKER_NONCE = 0x0d01n;
const MAKER_NONCE = 0x1234567n;
const EPHS = [0x0e01n, 0x0e02n, 0x0e03n, 0x0e04n] as const;
const ACCOUNT_SLOT = 777n;
const ACCOUNT_SECRET = 0x0a11ce5ec2e7n;
const TREE_DEPTH = 32;

const hex = (v: bigint): string => `0x${v.toString(16).padStart(64, "0")}`;

export interface SwapSide {
  spend: SwapSpend;
  nkX: bigint;
  // taker: change then received; maker: received then change
  outA: SwapOutput;
  outB: SwapOutput;
}

export interface SwapFixture {
  /** the maker's settle inputs for a given intent proof */
  settle: (intent: SwapIntentProof) => SwapSettleInputs;
  c: AffinePoint;
  ksRoot: bigint;
  taker: SwapSide;
  maker: SwapSide;
  takerContext: SpendContext;
  makerContext: SpendContext;
  intent: SwapIntentInputs;
  /** the 26 public words swap_intent must expose */
  intentWords: string[];
  /** the 43 public words swap_settle must expose */
  settleWords: string[];
}

function note(
  assetId: bigint,
  value: bigint,
  owner: bigint,
  psi: bigint,
  parents: bigint,
  cMintX: bigint,
): Note {
  return {
    noteVersion: 1n,
    assetId,
    noteType: 0n,
    conditionsHash: 0n,
    value,
    owner,
    psi,
    parents,
    cMintX,
  };
}

async function output(
  c: AffinePoint,
  assetId: bigint,
  value: bigint,
  owner: bigint,
  index: bigint,
  eph: bigint,
): Promise<SwapOutput> {
  const psi = await psiFromCek(await ecdhX(eph, c));
  return {
    note: note(assetId, value, owner, psi, packParents(index, 0n), c.x),
    eph,
    blind: 0n,
  };
}

function keyKeystore(): SpendKeystore {
  return {
    isAccount: false,
    slot: 0n,
    accSecret: 0n,
    blind: 0n,
    leaf: {
      accountId: 0n,
      version: 0n,
      spendCommit: 0n,
      recoveryCommit: 0n,
      pendingCommit: 0n,
      pendingEta: 0n,
    },
    path: Array.from({ length: KS_DEPTH }, () => 0n),
  };
}

// The fixture keystore root: the account leaf of fixtures.ks_root(), which key owners pass as the pool's current root.
async function fixtureKsRoot(): Promise<bigint> {
  const id = await accountId(ACCOUNT_SLOT, ACCOUNT_SECRET);
  const leaf = {
    accountId: id,
    version: 1n,
    spendCommit: await keyCommit(id, await fixedBase(SPENDER_ASK)),
    recoveryCommit: 0n,
    pendingCommit: 0n,
    pendingEta: 0n,
  };
  const path = Array.from({ length: KS_DEPTH }, (_, i) => BigInt(1000 + i));
  return rootFromPath(await leafHash(leaf), ACCOUNT_SLOT, path);
}

function pathWith(sibling: bigint): bigint[] {
  const p = Array.from({ length: TREE_DEPTH }, () => 0n);
  p[0] = sibling;
  return p;
}

async function ciphertext(c: AffinePoint, o: SwapOutput, nkX: bigint) {
  const leaf = await noteLeaf(o.note);
  const ct = await encryptWords(
    await ecdhX(o.eph, c),
    { leaf },
    selfPlaintext(o.note, nkX),
  );
  return [leaf, (await fixedBase(o.eph)).x, ...ct];
}

export interface SwapFixtureOptions {
  takerBound?: bigint;
  makerBound?: bigint;
  /** what the maker's input pays the taker (50 in the honest swap); the maker's change keeps the rest of 80 */
  makerPays?: bigint;
}

export async function swapFixture(
  opts: SwapFixtureOptions = {},
): Promise<SwapFixture> {
  const takerBound = opts.takerBound ?? TAKER_BOUND;
  const makerBound = opts.makerBound ?? MAKER_BOUND;
  const c = await fixedBase(COMPLIANCE_SECRET);
  const ksRoot = await fixtureKsRoot();
  const takerNkX = (await fixedBase(SPENDER_NK)).x;
  const makerNkX = (await fixedBase(MAKER_NK)).x;
  const takerAk = await fixedBase(SPENDER_ASK);
  const makerAk = await fixedBase(MAKER_ASK);
  const takerOwner = await keyOwner(takerAk, takerNkX);
  const makerOwner = await keyOwner(makerAk, makerNkX);
  const takerIn = note(ASSET, 100n, takerOwner, TAKER_PSI, 0n, c.x);
  const makerIn = note(SWAP_WANT, 80n, makerOwner, MAKER_PSI, 0n, c.x);
  const takerLeaf = await noteLeaf(takerIn);
  const makerLeaf = await noteLeaf(makerIn);
  const root = (
    await taggedHash(0n, [new Fr(takerLeaf), new Fr(makerLeaf), new Fr(0n)])
  ).toBigInt();

  const tChange = await output(c, ASSET, 40n, takerOwner, 0n, EPHS[0]);
  const tReceived = await output(c, SWAP_WANT, 50n, takerOwner, 0n, EPHS[1]);
  const mReceived = await output(c, ASSET, 60n, makerOwner, 1n, EPHS[2]);
  const mChange = await output(
    c,
    SWAP_WANT,
    80n - (opts.makerPays ?? 50n),
    makerOwner,
    1n,
    EPHS[3],
  );
  const takerNf = await nullifier(SPENDER_NK, c, TAKER_PSI, 0n);
  const makerNf = await nullifier(MAKER_NK, c, MAKER_PSI, 1n);

  const takerSig = await schnorrSign(
    SPENDER_ASK,
    TAKER_NONCE,
    await swapIntentMessage(
      takerNf,
      await noteLeaf(tChange.note),
      await noteLeaf(tReceived.note),
      takerBound,
    ),
  );
  const makerSig = await schnorrSign(
    MAKER_ASK,
    MAKER_NONCE,
    await swapSettleMessage(
      makerNf,
      await noteLeaf(mReceived.note),
      await noteLeaf(mChange.note),
      makerBound,
    ),
  );
  const taker: SwapSide = {
    spend: {
      noteIn: takerIn,
      ak: takerAk,
      nk: SPENDER_NK,
      keystore: keyKeystore(),
      cMint: c,
      index: 0n,
      path: pathWith(makerLeaf),
      signature: takerSig,
    },
    nkX: takerNkX,
    outA: tChange,
    outB: tReceived,
  };
  const maker: SwapSide = {
    spend: {
      noteIn: makerIn,
      ak: makerAk,
      nk: MAKER_NK,
      keystore: keyKeystore(),
      cMint: c,
      index: 1n,
      path: pathWith(takerLeaf),
      signature: makerSig,
    },
    nkX: makerNkX,
    outA: mReceived,
    outB: mChange,
  };
  const takerContext: SpendContext = {
    boundParamsHash: takerBound,
    timeWord: TIME_WORD,
    ksRoot,
    hookRoot: TAKER_HOOK_ROOT,
    compliancePk: c,
  };
  const makerContext: SpendContext = {
    boundParamsHash: makerBound,
    timeWord: MAKER_TIME_WORD,
    ksRoot: MAKER_KS_ROOT,
    hookRoot: MAKER_HOOK_ROOT,
    compliancePk: c,
  };
  const prefix = (x: SpendContext) => [
    x.boundParamsHash,
    x.timeWord,
    x.ksRoot,
    x.hookRoot,
    c.x,
    c.y,
  ];

  const takerOut = [
    ...(await ciphertext(c, tChange, takerNkX)),
    ...(await ciphertext(c, tReceived, takerNkX)),
  ];
  const intentWords = [
    ...prefix(takerContext),
    takerNf,
    root,
    ASSET,
    SWAP_WANT,
    60n,
    50n,
    ...takerOut,
  ].map(hex);
  const settleWords = [
    ...prefix(makerContext),
    ...prefix(takerContext).slice(0, 4),
    await swapTerms({
      giveAssetId: ASSET,
      giveValue: 60n,
      wantAssetId: SWAP_WANT,
      minReturn: TAKER_MIN,
      salt: TAKER_SALT,
    }),
    await swapTerms({
      giveAssetId: SWAP_WANT,
      giveValue: 50n,
      wantAssetId: ASSET,
      minReturn: MAKER_MIN,
      salt: MAKER_SALT,
    }),
    takerNf,
    makerNf,
    root,
    ...takerOut,
    ...(await ciphertext(c, mReceived, makerNkX)),
    ...(await ciphertext(c, mChange, makerNkX)),
  ].map(hex);

  return {
    settle: (intent) => ({
      context: makerContext,
      intent,
      takerMinReturn: TAKER_MIN,
      takerSalt: TAKER_SALT,
      spend: maker.spend,
      makerMinReturn: MAKER_MIN,
      makerSalt: MAKER_SALT,
      received: mReceived,
      change: mChange,
    }),
    c,
    ksRoot,
    taker,
    maker,
    takerContext,
    makerContext,
    intent: {
      context: takerContext,
      spend: taker.spend,
      giveValue: 60n,
      change: tChange,
      received: tReceived,
    },
    intentWords,
    settleWords,
  };
}
