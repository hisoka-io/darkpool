import { Fr } from "@aztec/foundation/fields";
import { taggedHash } from "./sponge.js";
import { TAG } from "./tags.js";

// Signed spend messages. MUST match Noir v2/shared_v2/src/message.nr.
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

export async function claimMessage(
  memoId: bigint,
  outLeaf: bigint,
  boundParamsHash: bigint,
): Promise<bigint> {
  return (
    await taggedHash(TAG.MSG_CLAIM, [
      fr(memoId),
      fr(outLeaf),
      fr(boundParamsHash),
    ])
  ).toBigInt();
}
