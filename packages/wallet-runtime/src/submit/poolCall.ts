import { Fr } from "@aztec/foundation/fields";
import { getAddress, isAddress } from "ethers";
import { DARK_POOL_INTERFACE } from "../abi.js";
import { WalletRuntimeError } from "../errors.js";
import type { PoolCall } from "./ports.js";

/** IDarkPool.BoundContext: the words of a proof's bound_params_hash that travel beside the proof. */
export interface BoundContext {
  /** The only allowed msg.sender, or the zero address for anyone. */
  readonly submitter: string;
  /** The last valid block timestamp, or 0 for none. */
  readonly expiry: bigint;
  /** The action's 64-byte sender record. */
  readonly record: readonly [bigint, bigint];
}

export type PoolStatement =
  | "deposit"
  | "withdraw"
  | "transfer"
  | "join"
  | "split";

interface StatementLayout {
  readonly entrypoint: string;
  readonly length: number;
  /** Statement words the pool spends as nullifiers, in the order it spends them. */
  readonly nullifiers: readonly number[];
  /** Statement words the pool inserts as leaves, in the order it inserts them. */
  readonly leaves: readonly number[];
}

/**
 * Each entrypoint's statement layout, as DarkPool.sol documents it beside the entrypoint and CircuitIds.sol pins the
 * lengths: deposit inserts [3]; withdraw spends [8] and inserts the change [11]; transfer spends [6] and inserts the
 * memo [8] then the change [19]; join spends [6] and [7] and inserts [9]; split spends [6] and inserts [8] then [15].
 */
export const POOL_STATEMENTS: Readonly<Record<PoolStatement, StatementLayout>> =
  Object.freeze({
    deposit: { entrypoint: "deposit", length: 12, nullifiers: [], leaves: [3] },
    withdraw: {
      entrypoint: "withdraw",
      length: 18,
      nullifiers: [8],
      leaves: [11],
    },
    transfer: {
      entrypoint: "privateTransfer",
      length: 26,
      nullifiers: [6],
      leaves: [8, 19],
    },
    join: { entrypoint: "join", length: 16, nullifiers: [6, 7], leaves: [9] },
    split: {
      entrypoint: "split",
      length: 22,
      nullifiers: [6],
      leaves: [8, 15],
    },
  });

/** A proven action, ready for the pool: the statement as the prover returned it, word for word. */
export type PoolAction =
  | {
      readonly statement: "deposit" | "transfer" | "join" | "split";
      readonly proof: string;
      readonly publicInputs: readonly string[];
      readonly context: BoundContext;
    }
  | {
      readonly statement: "withdraw";
      readonly proof: string;
      readonly publicInputs: readonly string[];
      readonly context: BoundContext;
      /** What the recipient is asked to accept; zero for a recipient without code. */
      readonly intentHash: string;
    };

/** The pool call of an action and what the runtime confirms from logs afterwards. */
export interface PreparedPoolCall {
  readonly call: PoolCall;
  readonly nullifiers: readonly Fr[];
  readonly commitments: readonly Fr[];
}

const BN254_FR = Fr.MODULUS;
const WORD = /^0x[0-9a-fA-F]{64}$/;
const UINT64_MAX = (1n << 64n) - 1n;
const UINT256_MAX = (1n << 256n) - 1n;

function mismatch(message: string, context: Record<string, string>): never {
  throw new WalletRuntimeError("PUBLIC_INPUT_MISMATCH", message, context);
}

function canonicalWord(value: string, what: string): bigint {
  if (!WORD.test(value))
    mismatch(`${what} is not a 32-byte hex word`, { what, value });
  const word = BigInt(value);
  if (word >= BN254_FR)
    mismatch(
      `${what} is not below the BN254 scalar field modulus, which the pool refuses`,
      {
        what,
        value,
      },
    );
  return word;
}

function boundContext(ctx: BoundContext): {
  submitter: string;
  expiry: bigint;
  record: [bigint, bigint];
} {
  if (!isAddress(ctx.submitter))
    mismatch("the bound context's submitter is not an address", {
      submitter: ctx.submitter,
    });
  if (ctx.expiry < 0n || ctx.expiry > UINT64_MAX)
    mismatch("the bound context's expiry is outside uint64", {
      expiry: ctx.expiry.toString(),
    });
  for (const [i, word] of ctx.record.entries()) {
    if (word < 0n || word > UINT256_MAX)
      mismatch(`the bound context's record word ${i} is outside uint256`, {
        record: word.toString(),
      });
  }
  return {
    submitter: getAddress(ctx.submitter),
    expiry: ctx.expiry,
    record: [ctx.record[0], ctx.record[1]],
  };
}

/**
 * Encodes `action` for `pool` and reads its nullifiers and leaves from the statement. Refuses a statement of the wrong
 * length, a word the pool would refuse as non-canonical, a withdraw recipient above 160 bits and a bound context that
 * does not fit its ABI types, so a malformed action fails here with the word named instead of in the simulation.
 */
export function preparePoolCall(
  pool: string,
  action: PoolAction,
): PreparedPoolCall {
  if (!isAddress(pool)) mismatch("the pool is not an address", { pool });
  const layout = POOL_STATEMENTS[action.statement];
  if (action.publicInputs.length !== layout.length)
    mismatch(
      `a ${action.statement} statement has ${layout.length} words, got ${action.publicInputs.length}`,
      {
        statement: action.statement,
        length: String(action.publicInputs.length),
      },
    );
  const words = action.publicInputs.map((w, i) =>
    canonicalWord(w, `${action.statement} statement word ${i}`),
  );
  const at = (i: number): bigint => {
    const word = words[i];
    if (word === undefined)
      mismatch(`${action.statement} statement word ${i} is missing`, {
        statement: action.statement,
      });
    return word;
  };
  const ctx = boundContext(action.context);
  const args: unknown[] = [action.proof, action.publicInputs, ctx];
  if (action.statement === "withdraw") {
    if (at(6) >> 160n !== 0n)
      mismatch(
        "the withdraw recipient word [6] carries bits above 160, which the pool refuses",
        {
          recipient: action.publicInputs[6] ?? "",
        },
      );
    if (!WORD.test(action.intentHash))
      mismatch("the withdraw intent hash is not a 32-byte hex word", {
        intentHash: action.intentHash,
      });
    args.push(action.intentHash);
  }
  return {
    call: {
      to: getAddress(pool),
      data: DARK_POOL_INTERFACE.encodeFunctionData(layout.entrypoint, args),
    },
    nullifiers: layout.nullifiers.map((i) => new Fr(at(i))),
    commitments: layout.leaves.map((i) => new Fr(at(i))),
  };
}
