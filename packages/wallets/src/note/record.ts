import { poseidon2Permutation } from "@aztec/foundation/crypto";
import { Fr } from "@aztec/foundation/fields";
import { concat, keccak256, toBeHex } from "ethers";
import { FR_MODULUS } from "./grumpkin.js";
import { TAG } from "./tags.js";

// The 64-byte sender record every action carries as event data, bound through data_hash (MUST match evm-contracts
// NoteLib.dataHash and the Noir sponge.nr record vector). One permutation keyed by the sender's ovk:
//   (s0, s1, _) = perm([ovk, anchor, out_leaf, OUT])
//   record = [s0, V_d.x + s1]          the payee's view key x of the payment output out_leaf
//   filler = [s0, s1]                  no payee: the same record with payee word 0
// anchor is the action's first input nullifier; for a deposit, its output leaf; for a posting, which has no leaf
// until a payer pays, its posted core. out_leaf is the leaf of the payment output the record describes, otherwise the
// anchor's output (the deposit leaf or the posted core). Both halves are stream words or a field sum, so every record
// is two canonical field elements and, without ovk, a filler reads like a real record.
export type SenderRecord = [bigint, bigint];

export class SenderRecordError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "SenderRecordError";
  }
}

function canonical(name: string, v: bigint): Fr {
  if (v < 0n || v >= FR_MODULUS)
    throw new SenderRecordError(
      `${name} 0x${v.toString(16)} is not a canonical field element`,
    );
  return new Fr(v);
}

async function recordStream(
  ovk: bigint,
  anchor: bigint,
  outLeaf: bigint,
): Promise<[bigint, bigint]> {
  const s = await poseidon2Permutation([
    canonical("ovk", ovk),
    canonical("anchor", anchor),
    canonical("output leaf", outLeaf),
    new Fr(TAG.OUT),
  ]);
  return [s[0].toBigInt(), s[1].toBigInt()];
}

// payeeX null writes the filler.
export async function senderRecord(
  ovk: bigint,
  anchor: bigint,
  outLeaf: bigint,
  payeeX: bigint | null,
): Promise<SenderRecord> {
  const [s0, s1] = await recordStream(ovk, anchor, outLeaf);
  if (payeeX === null) return [s0, s1];
  const x = canonical("payee view key x", payeeX).toBigInt();
  if (x === 0n)
    throw new SenderRecordError(
      "payee view key x 0 is the filler marker, not an address",
    );
  return [s0, (s1 + x) % FR_MODULUS];
}

// The owner's reading: "foreign" when the record was not written under this ovk for this anchor and output. A half of
// p or more is refused: no wallet writes one and the pool's dataHash refuses it, so it is not a record at all.
export async function openSenderRecord(
  ovk: bigint,
  anchor: bigint,
  outLeaf: bigint,
  record: SenderRecord,
): Promise<{ payeeX: bigint | null } | "foreign"> {
  record.forEach((h, i) => canonical(`sender record half ${i}`, h));
  const [s0, s1] = await recordStream(ovk, anchor, outLeaf);
  if (record[0] !== s0) return "foreign";
  const x = (((record[1] - s1) % FR_MODULUS) + FR_MODULUS) % FR_MODULUS;
  return { payeeX: x === 0n ? null : x };
}

// data_hash = keccak256 of the 64 record bytes followed by the action's rule blob, 32 bytes per word. The record is
// always exactly 64 bytes, so the split is unambiguous, and with no blob this is keccak256(abi.encode(r0, r1)). Every
// word is refused unless canonical, as every record, filler and encrypted rule word the wallet writes is.
export function dataHash(
  record: SenderRecord,
  ruleBlob: readonly bigint[] = [],
): string {
  const words = [
    ...record.map((h, i) => canonical(`sender record half ${i}`, h)),
    ...ruleBlob.map((w, i) => canonical(`rule blob word ${i}`, w)),
  ];
  return keccak256(concat(words.map((w) => toBeHex(w.toBigInt(), 32))));
}
