import { Fr } from "@aztec/foundation/fields";
import { AbiCoder, keccak256, toUtf8Bytes } from "ethers";
import { FR_MODULUS } from "./grumpkin.js";
import { taggedHash } from "./sponge.js";
import { TAG } from "./tags.js";

// bound_params_hash and the context words of every statement. MUST match evm-contracts NoteLib.
export const BOUND_DOMAIN = keccak256(toUtf8Bytes("hisoka.howl.bound"));

// First word of every action_params preimage, so two actions that share a circuit id (a plain withdraw, a fee
// withdraw, an adaptor spend) can never present one another's parameters, and every action carries its own word.
export const ACTION_DOMAIN = {
  DEPOSIT: keccak256(toUtf8Bytes("hisoka.howl.action.deposit")),
  TRANSFER: keccak256(toUtf8Bytes("hisoka.howl.action.transfer")),
  JOIN: keccak256(toUtf8Bytes("hisoka.howl.action.join")),
  SPLIT: keccak256(toUtf8Bytes("hisoka.howl.action.split")),
  WITHDRAW: keccak256(toUtf8Bytes("hisoka.howl.action.withdraw")),
  FEE: keccak256(toUtf8Bytes("hisoka.howl.action.fee")),
  COMPLETION: keccak256(toUtf8Bytes("hisoka.howl.action.completion")),
  POSTING: keccak256(toUtf8Bytes("hisoka.howl.action.posting")),
  SWAP: keccak256(toUtf8Bytes("hisoka.howl.action.swap")),
} as const;

// First word of a fee withdraw's intent hash.
export const FEE_DOMAIN = keccak256(toUtf8Bytes("hisoka.howl.fee"));

const TWO_POW_64 = 1n << 64n;
const TWO_POW_128 = 1n << 128n;
const TWO_POW_232 = 1n << 232n;
const abi = AbiCoder.defaultAbiCoder();

export interface BoundParams {
  chainId: bigint;
  pool: string;
  circuitId: bigint;
  submitter: string;
  expiry: bigint;
  // the action's own parameters; omitted only for deposit, transfer, join and split, which take plainActionParams
  actionParams?: string;
  // keccak256 of the action's 64-byte sender record (record.ts dataHash); every action emits one
  dataHash: string;
}

export class BoundParamsError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "BoundParamsError";
  }
}

function u64(name: string, v: bigint): bigint {
  if (v < 0n || v >= TWO_POW_64)
    throw new BoundParamsError(`${name} ${v} must fit uint64`);
  return v;
}

function field(name: string, v: bigint): bigint {
  if (v < 0n || v >= FR_MODULUS)
    throw new BoundParamsError(
      `${name} 0x${v.toString(16)} is not a canonical field element`,
    );
  return v;
}

// Circuit ids of the actions with no parameters of their own (evm-contracts CircuitIds.sol).
const PLAIN_ACTIONS: ReadonlyMap<bigint, string> = new Map([
  [0n, ACTION_DOMAIN.DEPOSIT],
  [2n, ACTION_DOMAIN.TRANSFER],
  [3n, ACTION_DOMAIN.JOIN],
  [4n, ACTION_DOMAIN.SPLIT],
]);

// action_params of deposit, transfer, join and split: keccak256(abi.encode(ACTION_<kind>)). MUST match NoteLib
// plainActionParams.
export function plainActionParams(circuitId: bigint): string {
  const domain = PLAIN_ACTIONS.get(circuitId);
  if (domain === undefined)
    throw new BoundParamsError(
      `circuit ${circuitId} binds action parameters of its own; pass them`,
    );
  return keccak256(abi.encode(["bytes32"], [domain]));
}

// keccak256(abi.encode(BOUND_DOMAIN, chainid, pool, circuit_id, submitter, expiry, action_params, data_hash)) mod p
export function boundParamsHash(p: BoundParams): bigint {
  const encoded = abi.encode(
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
      u64("expiry", p.expiry),
      p.actionParams ?? plainActionParams(p.circuitId),
      p.dataHash,
    ],
  );
  return BigInt(keccak256(encoded)) % FR_MODULUS;
}

// expiry 0 means "until the note is spent". The owner's own prover may use it; a witness handed to another prover
// carries a non-zero expiry within maxLifetime of now (the keystore window the action is proven against), or that
// prover could hold the signed action and land it at any later time.
export function assertDelegable(
  p: Pick<BoundParams, "expiry">,
  now: bigint,
  maxLifetime: bigint,
): void {
  const expiry = u64("expiry", p.expiry);
  if (expiry === 0n)
    throw new BoundParamsError(
      "a witness handed to another prover needs a non-zero expiry",
    );
  if (expiry <= now)
    throw new BoundParamsError(`expiry ${expiry} is not after now ${now}`);
  if (expiry - now > maxLifetime)
    throw new BoundParamsError(
      `expiry ${expiry} is more than ${maxLifetime} s after now ${now}`,
    );
}

// The recipient also rides as a field public input of the withdraw statement, uint256(uint160(recipient)); the
// pool computes this hash from that same input.
export function withdrawActionParams(
  recipient: string,
  intentHash: string,
): string {
  return keccak256(
    abi.encode(
      ["bytes32", "address", "bytes32"],
      [ACTION_DOMAIN.WITHDRAW, recipient, intentHash],
    ),
  );
}

// A relayer fee: a withdraw to the payment adapter whose intent is feeIntentHash. Its own domain word means a fee
// proof never verifies where a plain withdraw is expected, so the fee cannot pay without its paired action.
export function feeActionParams(adapter: string, intentHash: string): string {
  return keccak256(
    abi.encode(
      ["bytes32", "address", "bytes32"],
      [ACTION_DOMAIN.FEE, adapter, intentHash],
    ),
  );
}

export interface CoreBound {
  core: bigint;
  assetId: bigint;
  minValue: bigint;
}

function coreBound(c: CoreBound, i: number): [bigint, bigint, bigint] {
  field(`core ${i}`, c.core);
  if (c.assetId < 0n || c.assetId >= TWO_POW_232)
    throw new BoundParamsError(`core ${i} asset id must be below 2^232`);
  if (c.minValue < 0n || c.minValue >= TWO_POW_128)
    throw new BoundParamsError(`core ${i} minimum value must be below 2^128`);
  return [c.core, c.assetId, c.minValue];
}

// An adaptor spend that completes partial notes in the same transaction: the target and call it makes, each core
// with the asset and minimum value it may be completed with, where a refused output goes, and until when.
export function completionActionParams(
  target: string,
  callHash: string,
  cores: CoreBound[],
  refund: string,
  expiry: bigint,
): string {
  if (cores.length === 0)
    throw new BoundParamsError("a completion binds at least one core");
  return keccak256(
    abi.encode(
      [
        "bytes32",
        "address",
        "bytes32",
        "tuple(uint256,uint256,uint256)[]",
        "address",
        "uint64",
      ],
      [
        ACTION_DOMAIN.COMPLETION,
        target,
        callHash,
        cores.map(coreBound),
        refund,
        u64("completion expiry", expiry),
      ],
    ),
  );
}

// A public payer's posting of a partial note: its core, the asset and minimum value it accepts, and who is refunded
// after the posting's expiry.
export function postingActionParams(
  core: bigint,
  assetId: bigint,
  minValue: bigint,
  refundTo: string,
  expiry: bigint,
): string {
  const [c, a, m] = coreBound({ core, assetId, minValue }, 0);
  return keccak256(
    abi.encode(
      ["bytes32", "uint256", "uint256", "uint256", "address", "uint64"],
      [ACTION_DOMAIN.POSTING, c, a, m, refundTo, u64("posting expiry", expiry)],
    ),
  );
}

// One party's side of a private swap: what it gives, what it wants, the least it accepts in return and the solver fee
// it pays. giveValue is everything the party parts with, the fee included; the fee is paid in the give asset to the
// note owner feePayeeOwner, under the view key whose x is feePayeeTag. The salt hides the terms from everyone who only
// sees the commitment (the chain, through action_params), so each order draws a fresh non-zero salt: a zero or reused
// salt leaves listed assets, round amounts and known solvers open to a brute force.
export interface SwapTerms {
  giveAssetId: bigint;
  giveValue: bigint;
  wantAssetId: bigint;
  minReturn: bigint;
  feeValue: bigint;
  feePayeeOwner: bigint;
  feePayeeTag: bigint;
  salt: bigint;
}

// H_SWAP_TERMS([give_asset, give_value, want_asset, min_return, fee_value, fee_owner, fee_tag, salt]). MUST match Noir
// kage_lib terms; the settle circuit recomputes it for both parties from the values it enforces, the fee notes it
// mints included.
export async function swapTerms(t: SwapTerms): Promise<bigint> {
  if (t.giveValue <= 0n || t.giveValue >= TWO_POW_128)
    throw new BoundParamsError("swap give value must be in [1, 2^128)");
  if (t.minReturn < 0n || t.minReturn >= TWO_POW_128)
    throw new BoundParamsError("swap minimum return must be below 2^128");
  if (t.feeValue < 0n || t.feeValue >= t.giveValue)
    throw new BoundParamsError(
      `swap fee ${t.feeValue} must be in [0, give value ${t.giveValue})`,
    );
  for (const [name, id] of [
    ["give", t.giveAssetId],
    ["want", t.wantAssetId],
  ] as const)
    if (id <= 0n || id >= TWO_POW_232)
      throw new BoundParamsError(`swap ${name} asset id must be in [1, 2^232)`);
  if (t.giveAssetId === t.wantAssetId)
    throw new BoundParamsError("swap give and want assets must differ");
  if (field("swap fee payee owner", t.feePayeeOwner) === 0n)
    throw new BoundParamsError("swap fee payee owner must be non-zero");
  if (field("swap fee payee tag", t.feePayeeTag) === 0n)
    throw new BoundParamsError("swap fee payee tag must be non-zero");
  if (field("swap salt", t.salt) === 0n)
    throw new BoundParamsError(
      "swap salt must be non-zero and fresh per order",
    );
  return (
    await taggedHash(TAG.SWAP_TERMS, [
      new Fr(t.giveAssetId),
      new Fr(t.giveValue),
      new Fr(t.wantAssetId),
      new Fr(t.minReturn),
      new Fr(t.feeValue),
      new Fr(t.feePayeeOwner),
      new Fr(t.feePayeeTag),
      new Fr(t.salt),
    ])
  ).toBigInt();
}

// action_params of one party's side of a private swap: its salted terms commitment (swapTerms).
export function swapActionParams(termsCommitment: bigint): string {
  return keccak256(
    abi.encode(
      ["bytes32", "uint256"],
      [ACTION_DOMAIN.SWAP, field("swap terms commitment", termsCommitment)],
    ),
  );
}

// intent_hash of a fee withdraw. pairedKey is the paired action's first input nullifier; for a deposit, which spends
// nothing, its output leaf; for a posting, which has no leaf until a payer pays, its posted core. The bound hash
// alone is shared by any action another prover builds with the same context words, the key is not.
export function feeIntentHash(
  pairedBoundHash: bigint,
  pairedKey: bigint,
  noxPaymentId: string,
): string {
  return keccak256(
    abi.encode(
      ["bytes32", "uint256", "uint256", "bytes32"],
      [
        FEE_DOMAIN,
        field("paired bound hash", pairedBoundHash),
        field("paired key", pairedKey),
        noxPaymentId,
      ],
    ),
  );
}

// The time word of every spend statement: now + root_time * 2^64, both below 2^64. now is the proof time the
// keystore window accepts; root_time is the stamp of the proof's Merkle root, filled in by the pool.
export function timeWord(now: bigint, rootTime: bigint): bigint {
  return u64("now", now) + u64("root time", rootTime) * TWO_POW_64;
}

export function splitTimeWord(word: bigint): { now: bigint; rootTime: bigint } {
  if (word < 0n || word >= TWO_POW_128)
    throw new BoundParamsError(
      `time word 0x${word.toString(16)} must be below 2^128`,
    );
  return { now: word % TWO_POW_64, rootTime: word / TWO_POW_64 };
}
