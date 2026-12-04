import { AbiCoder, keccak256, toUtf8Bytes } from "ethers";
import { FR_MODULUS } from "./grumpkin.js";

// bound_params_hash of the note format. MUST match evm-contracts NoteLib.boundParamsHashFor.
export const BOUND_DOMAIN = keccak256(toUtf8Bytes("hisoka.howl.bound"));
const ZERO_WORD = `0x${"00".repeat(32)}`;

export interface BoundParams {
  chainId: bigint;
  pool: string;
  circuitId: bigint;
  submitter: string;
  expiry: bigint;
  ruleTableRoot?: string;
  actionParams?: string;
}

export class BoundParamsError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "BoundParamsError";
  }
}

export function boundParamsHash(p: BoundParams): bigint {
  if (p.expiry < 0n || p.expiry >= 1n << 64n) {
    throw new BoundParamsError(`expiry ${p.expiry} must fit uint64`);
  }
  const encoded = AbiCoder.defaultAbiCoder().encode(
    [
      "bytes32",
      "uint256",
      "address",
      "uint256",
      "address",
      "uint64",
      "bytes32",
      "bytes32",
    ],
    [
      BOUND_DOMAIN,
      p.chainId,
      p.pool,
      p.circuitId,
      p.submitter,
      p.expiry,
      p.ruleTableRoot ?? ZERO_WORD,
      p.actionParams ?? ZERO_WORD,
    ],
  );
  return BigInt(keccak256(encoded)) % FR_MODULUS;
}

export function withdrawActionParams(
  recipient: string,
  intentHash: string,
): string {
  return keccak256(
    AbiCoder.defaultAbiCoder().encode(
      ["address", "bytes32"],
      [recipient, intentHash],
    ),
  );
}
