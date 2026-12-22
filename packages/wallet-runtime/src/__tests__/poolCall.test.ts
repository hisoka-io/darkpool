import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { getAddress } from "ethers";
import { DARK_POOL_INTERFACE } from "../abi.js";
import { WalletRuntimeError } from "../errors.js";
import {
  POOL_STATEMENTS,
  preparePoolCall,
  type BoundContext,
  type PoolAction,
  type PoolStatement,
} from "../submit/poolCall.js";

const POOL = "0x6dab00000000000000000000000000000000beef";
const CONTEXT: BoundContext = {
  submitter: "0x00000000000000000000000000000000000000f0",
  expiry: 1_900_000_000n,
  record: [11n, 12n],
};
const INTENT = `0x${"00".repeat(32)}`;
const PROOF = "0xc0ffee";
const FR_MODULUS =
  52435875175126190479447740508185965837690552500527637822603658699938581184513n;
const word = (v: bigint): string => `0x${v.toString(16).padStart(64, "0")}`;
const STATEMENTS = Object.keys(POOL_STATEMENTS) as PoolStatement[];

const repository = fileURLToPath(new URL("../../../../", import.meta.url));
const contract = (path: string): string =>
  readFileSync(`${repository}packages/evm-contracts/contracts/${path}`, "utf8");

/** The body of the first Solidity function named `name`, up to the next function. */
function body(source: string, name: string): string {
  const start = source.indexOf(`function ${name}(`);
  if (start < 0) throw new Error(`no function ${name}`);
  const next = source.indexOf("\n    function ", start + 1);
  return source.slice(start, next < 0 ? undefined : next);
}

const indices = (text: string, pattern: RegExp): number[] =>
  [...text.matchAll(pattern)].map((m) => Number(m[1]));

/** Statement word i is 100 + i, so every word names its own position. */
function action(statement: PoolStatement, length?: number): PoolAction {
  const publicInputs = Array.from(
    { length: length ?? POOL_STATEMENTS[statement].length },
    (_, i) => word(100n + BigInt(i)),
  );
  return statement === "withdraw"
    ? {
        statement,
        proof: PROOF,
        publicInputs,
        context: CONTEXT,
        intentHash: INTENT,
      }
    : { statement, proof: PROOF, publicInputs, context: CONTEXT };
}

function refuses(run: () => unknown, pattern: RegExp): void {
  try {
    run();
  } catch (e) {
    expect(e).toBeInstanceOf(WalletRuntimeError);
    expect((e as WalletRuntimeError).code).toBe("PUBLIC_INPUT_MISMATCH");
    expect((e as Error).message).toMatch(pattern);
    return;
  }
  throw new Error(`accepted; expected a refusal matching ${pattern}`);
}

describe("pool statements", () => {
  it("match the pool's statement lengths and the words its entrypoints spend and insert", () => {
    const ids = contract("libraries/CircuitIds.sol");
    const packed = /STATEMENT_LENGTHS = ([^;]+);/.exec(ids)?.[1];
    if (packed === undefined) throw new Error("no STATEMENT_LENGTHS");
    const lengths = new Map<number, number>();
    for (const term of packed.split("|").map((t) => t.replace(/[()\s]/g, ""))) {
      const [len, shift] = term.split("<<");
      lengths.set(Number(shift ?? 0) / 8, Number(len));
    }
    const circuitOf: Record<PoolStatement, number> = {
      deposit: 0,
      withdraw: 1,
      transfer: 2,
      join: 3,
      split: 4,
    };

    const pool = contract("DarkPool.sol");
    const admin = contract("libraries/DarkPoolAdmin.sol");
    const spent = /_spendNullifier\(_publicInputs\[(\d+)\]\)/g;
    const inserted = /_insertNote\(_publicInputs, (\d+),/g;
    const fromSource: Record<
      PoolStatement,
      { nullifiers: number[]; leaves: number[] }
    > = {
      deposit: {
        nullifiers: [],
        leaves: indices(body(pool, "deposit"), inserted),
      },
      withdraw: {
        nullifiers: indices(
          body(pool, "_payWithdraw"),
          /nullifierHash = _publicInputs\[(\d+)\]/g,
        ),
        leaves: indices(body(pool, "_payWithdraw"), inserted),
      },
      transfer: {
        nullifiers: indices(body(pool, "privateTransfer"), spent),
        leaves: [
          ...indices(body(admin, "insertMemo"), /bytes32 leaf = pi\[(\d+)\]/g),
          ...indices(body(pool, "privateTransfer"), inserted),
        ],
      },
      join: {
        nullifiers: indices(body(pool, "join"), spent),
        leaves: indices(body(pool, "join"), inserted),
      },
      split: {
        nullifiers: indices(body(pool, "split"), spent),
        leaves: indices(body(pool, "split"), inserted),
      },
    };
    for (const s of STATEMENTS) {
      const layout = POOL_STATEMENTS[s];
      expect(layout.length, s).toBe(lengths.get(circuitOf[s]));
      expect(layout.nullifiers, s).toEqual(fromSource[s].nullifiers);
      expect(layout.leaves, s).toEqual(fromSource[s].leaves);
    }
  });

  it.each(STATEMENTS)(
    "encodes a %s call the pool's ABI decodes, with its nullifiers and leaves",
    (statement: PoolStatement) => {
      const prepared = preparePoolCall(POOL, action(statement));
      const layout = POOL_STATEMENTS[statement];
      expect(prepared.call.to).toBe(getAddress(POOL));
      const decoded = DARK_POOL_INTERFACE.parseTransaction({
        data: prepared.call.data,
      });
      expect(decoded?.name).toBe(layout.entrypoint);
      expect(decoded?.args[0]).toBe(PROOF);
      expect([...(decoded?.args[1] as string[])]).toEqual(
        action(statement).publicInputs,
      );
      const ctx = decoded?.args[2] as unknown as [string, bigint, bigint[]];
      expect([ctx[0], ctx[1], [...ctx[2]]]).toEqual([
        getAddress(CONTEXT.submitter),
        CONTEXT.expiry,
        [...CONTEXT.record],
      ]);
      if (statement === "withdraw") expect(decoded?.args[3]).toBe(INTENT);
      expect(prepared.nullifiers.map((f) => f.toBigInt())).toEqual(
        layout.nullifiers.map((i) => 100n + BigInt(i)),
      );
      expect(prepared.commitments.map((f) => f.toBigInt())).toEqual(
        layout.leaves.map((i) => 100n + BigInt(i)),
      );
    },
  );

  it("refuses a statement of another length", () => {
    for (const s of STATEMENTS) {
      const n = POOL_STATEMENTS[s].length;
      refuses(() => preparePoolCall(POOL, action(s, n - 1)), /has \d+ words/);
      refuses(() => preparePoolCall(POOL, action(s, n + 1)), /has \d+ words/);
    }
  });

  it("refuses a word the pool would refuse as non-canonical, naming it", () => {
    const a = action("split");
    const publicInputs = [...a.publicInputs];
    publicInputs[15] = word(FR_MODULUS);
    refuses(
      () => preparePoolCall(POOL, { ...a, publicInputs }),
      /split statement word 15 is not below/,
    );
    publicInputs[15] = "0x01";
    refuses(
      () => preparePoolCall(POOL, { ...a, publicInputs }),
      /word 15 is not a 32-byte hex word/,
    );
  });

  it("accepts the largest canonical word, which a smaller modulus would refuse", () => {
    const a = action("split");
    const publicInputs = [...a.publicInputs];
    publicInputs[15] = word(FR_MODULUS - 1n);
    const prepared = preparePoolCall(POOL, { ...a, publicInputs });
    expect(prepared.commitments[1]?.toBigInt()).toBe(FR_MODULUS - 1n);
  });

  it("refuses a withdraw recipient above 160 bits and a malformed intent hash", () => {
    const a = action("withdraw");
    if (a.statement !== "withdraw") throw new Error("withdraw expected");
    const publicInputs = [...a.publicInputs];
    publicInputs[6] = word(1n << 160n);
    refuses(
      () => preparePoolCall(POOL, { ...a, publicInputs }),
      /recipient word \[6\] carries bits above 160/,
    );
    refuses(
      () => preparePoolCall(POOL, { ...a, intentHash: "0x1234" }),
      /intent hash is not a 32-byte hex word/,
    );
  });

  it("refuses a bound context outside its ABI types", () => {
    const a = action("join");
    refuses(
      () =>
        preparePoolCall(POOL, {
          ...a,
          context: { ...CONTEXT, submitter: "0x12" },
        }),
      /submitter is not an address/,
    );
    refuses(
      () =>
        preparePoolCall(POOL, {
          ...a,
          context: { ...CONTEXT, expiry: 1n << 64n },
        }),
      /expiry is outside uint64/,
    );
    refuses(
      () =>
        preparePoolCall(POOL, {
          ...a,
          context: { ...CONTEXT, record: [1n << 256n, 0n] },
        }),
      /record word 0 is outside uint256/,
    );
  });
});
