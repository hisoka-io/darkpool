import { Fr } from "../crypto/fields.js";
import { taggedHash } from "./sponge.js";
import { TAG } from "./tags.js";

// Signed spend messages. MUST match the message each spend circuit hashes (circuits-circom circuits/withdraw.circom,
// transfer.circom, join.circom, split.circom, rule_withdraw.circom and kage_side.circom).
const fr = (v: bigint): Fr => new Fr(v);

export async function withdrawMessage(
  nf: bigint,
  changeLeaf: bigint,
  withdrawValue: bigint,
  assetId: bigint,
  boundParamsHash: bigint,
): Promise<bigint> {
  return (
    await taggedHash(TAG.MSG_WITHDRAW, [
      fr(nf),
      fr(changeLeaf),
      fr(withdrawValue),
      fr(assetId),
      fr(boundParamsHash),
    ])
  ).toBigInt();
}

export async function transferMessage(
  nf: bigint,
  paymentLeaf: bigint,
  paymentTag: bigint,
  memo: [bigint, bigint],
  changeLeaf: bigint,
  boundParamsHash: bigint,
): Promise<bigint> {
  return (
    await taggedHash(TAG.MSG_TRANSFER, [
      fr(nf),
      fr(paymentLeaf),
      fr(paymentTag),
      fr(memo[0]),
      fr(memo[1]),
      fr(changeLeaf),
      fr(boundParamsHash),
    ])
  ).toBigInt();
}

export async function joinMessage(
  nfA: bigint,
  nfB: bigint,
  outLeaf: bigint,
  boundParamsHash: bigint,
): Promise<bigint> {
  return (
    await taggedHash(TAG.MSG_JOIN, [
      fr(nfA),
      fr(nfB),
      fr(outLeaf),
      fr(boundParamsHash),
    ])
  ).toBigInt();
}

export async function splitMessage(
  nf: bigint,
  out1Leaf: bigint,
  out2Leaf: bigint,
  boundParamsHash: bigint,
): Promise<bigint> {
  return (
    await taggedHash(TAG.MSG_SPLIT, [
      fr(nf),
      fr(out1Leaf),
      fr(out2Leaf),
      fr(boundParamsHash),
    ])
  ).toBigInt();
}

// A swap leg: an asset and an amount sealed with the order's salt (kage_side.circom). A side publishes what it gives
// and what it wants as two legs, and the pool settles two sides whose legs cross.
export async function swapLeg(
  assetId: bigint,
  value: bigint,
  salt: bigint,
): Promise<bigint> {
  return (
    await taggedHash(TAG.SWAP_LEG, [fr(assetId), fr(value), fr(salt)])
  ).toBigInt();
}

export interface SwapSideWords {
  readonly nullifier: bigint;
  readonly changeLeaf: bigint;
  readonly receivedLeaf: bigint;
  readonly feeLeaf: bigint;
  /** The fee payee's view key x. */
  readonly feeTag: bigint;
  readonly giveLeg: bigint;
  readonly wantLeg: bigint;
  /** Zero, or the nullifier of the only side this one settles with. */
  readonly partner: bigint;
  readonly boundParamsHash: bigint;
}

// One trader's side of a private swap, in the word order kage_side.circom signs.
export async function swapSideMessage(w: SwapSideWords): Promise<bigint> {
  return (
    await taggedHash(TAG.MSG_SWAP_SIDE, [
      fr(w.nullifier),
      fr(w.changeLeaf),
      fr(w.receivedLeaf),
      fr(w.feeLeaf),
      fr(w.feeTag),
      fr(w.giveLeg),
      fr(w.wantLeg),
      fr(w.partner),
      fr(w.boundParamsHash),
    ])
  ).toBigInt();
}
