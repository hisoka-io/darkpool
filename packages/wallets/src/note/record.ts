import { poseidon2Permutation } from "@aztec/foundation/crypto";
import { Fr } from "@aztec/foundation/fields";
import { AbiCoder, keccak256 } from "ethers";
import { FR_MODULUS } from "./grumpkin.js";
import { TAG } from "./tags.js";

// The 64-byte sender record every action carries as event data, bound through data_hash (MUST match evm-contracts
// NoteLib.dataHash and the Noir sponge.nr record vector). One permutation keyed by the sender's ovk:
//   (s0, s1, _) = perm([ovk, anchor, out_leaf, OUT])
//   record = [s0, V_d.x + s1]          the payee's view key x of the payment output out_leaf
//   filler = [s0, s1]                  no payee: the same record with payee word 0
// anchor is the action's first input nullifier, or its first output leaf when it spends nothing; out_leaf is the
// leaf of the payment output the record describes, or the action's first output leaf. Both halves are stream words or
// a field sum, so every record is two canonical field elements and, without ovk, a filler reads like a real record.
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

// The owner's reading: "foreign" when the record was not written under this ovk for this anchor and output.
export async function openSenderRecord(
  ovk: bigint,
  anchor: bigint,
  outLeaf: bigint,
  record: SenderRecord,
): Promise<{ payeeX: bigint | null } | "foreign"> {
  const [s0, s1] = await recordStream(ovk, anchor, outLeaf);
  if (record[0] !== s0) return "foreign";
  const x = (((record[1] - s1) % FR_MODULUS) + FR_MODULUS) % FR_MODULUS;
  return { payeeX: x === 0n ? null : x };
}

// data_hash = keccak256(abi.encode(r0, r1)): exactly the 64 event bytes, refused unless both halves are canonical.
export function dataHash(record: SenderRecord): string {
  const [r0, r1] = record.map((h, i) =>
    canonical(`sender record half ${i}`, h).toBigInt(),
  );
  return keccak256(
    AbiCoder.defaultAbiCoder().encode(["uint256", "uint256"], [r0, r1]),
  );
}
