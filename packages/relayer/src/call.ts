import {
  type BoundContext,
  DARK_POOL_INTERFACE,
  POOL_STATEMENTS,
} from "@hisoka/wallet-runtime";
import {
  getAddress,
  isAddress,
  keccak256,
  ZeroAddress,
  ZeroHash,
} from "ethers";
import { Refusal } from "./refusal.js";

/** The pool calls this service lands, by entrypoint. Shields leave from the visitor's own account. */
const LANDED = new Map(
  Object.values(POOL_STATEMENTS)
    .filter((s) => s.nullifiers.length > 0)
    .map((s) => [s.entrypoint, s]),
);

export interface RelayedCall {
  readonly to: string;
  readonly data: string;
  readonly hash: string;
  /** The words the call spends; none for a checkpoint. */
  readonly nullifiers: readonly string[];
  /** The last block time the pool takes it at, in seconds; 0 for no end. */
  readonly expiry: bigint;
  /** Whom a withdraw pays. */
  readonly payee: string | null;
}

/** The statement word of a withdraw that holds its payee, as DarkPool.sol documents beside the entrypoint. */
const PAYEE = 6;

/**
 * Reads a submitted call strictly: this pool, one of the five entrypoints, a statement of the right length, data that
 * encodes back to the same bytes, and a proof that anyone, or this relayer, may land.
 */
export function readCall(
  body: unknown,
  pool: string,
  relayer: string,
): RelayedCall {
  const { to, data } = (body ?? {}) as { to?: unknown; data?: unknown };
  if (typeof to !== "string" || !isAddress(to) || getAddress(to) !== pool)
    throw new Refusal("wrong-pool", "the call is not for this relayer's pool");
  if (typeof data !== "string" || !/^0x([0-9a-f]{2})+$/i.test(data))
    throw new Refusal("bad-call", "data is not hex bytes");
  const hex = data.toLowerCase();
  const hash = keccak256(hex);
  const fragment = DARK_POOL_INTERFACE.getFunction(hex.slice(0, 10));
  if (fragment?.name === "checkpoint" && hex.length === 10)
    return {
      to: pool,
      data: hex,
      hash,
      nullifiers: [],
      expiry: 0n,
      payee: null,
    };
  const layout = fragment === null ? undefined : LANDED.get(fragment.name);
  if (fragment === null || layout === undefined)
    throw new Refusal(
      "wrong-call",
      `this relayer lands ${[...LANDED.keys()].join(", ")} and checkpoint`,
    );
  let words: string[];
  let context: BoundContext;
  let intent: string = ZeroHash;
  try {
    const args = DARK_POOL_INTERFACE.decodeFunctionData(fragment, hex);
    if (DARK_POOL_INTERFACE.encodeFunctionData(fragment, args) !== hex)
      throw new Error("not the plain encoding");
    words = [...(args[1] as string[])];
    context = args[2] as BoundContext;
    if (args.length > 3) intent = args[3] as string;
  } catch {
    throw new Refusal("bad-call", `data does not decode as ${fragment.name}`);
  }
  if (words.length !== layout.length)
    throw new Refusal(
      "bad-call",
      `a ${fragment.name} statement has ${layout.length} words, got ${words.length}`,
    );
  if (context.submitter !== ZeroAddress && context.submitter !== relayer)
    throw new Refusal("other-sender", "the proof names another sender");
  if (intent !== ZeroHash)
    throw new Refusal(
      "payee-is-a-contract",
      "this relayer pays plain accounts, so the call carries no intent",
    );
  return {
    to: pool,
    data: hex,
    hash,
    nullifiers: layout.nullifiers.map((i) => words[i]!.toLowerCase()),
    expiry: context.expiry,
    payee:
      fragment.name === "withdraw"
        ? getAddress(`0x${words[PAYEE]!.slice(-40)}`)
        : null,
  };
}
