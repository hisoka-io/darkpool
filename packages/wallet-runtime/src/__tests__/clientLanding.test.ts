import { Interface, toBeHex, ZeroAddress, ZeroHash } from "ethers";
import { describe, expect, it } from "vitest";
import { DARK_POOL_INTERFACE } from "../abi.js";
import { landingIn, type PlacedLog } from "../client/landing.js";
import type { OpenAction } from "../client/rows.js";
import {
  POOL_STATEMENTS,
  type PoolStatement,
  preparePoolCall,
} from "../submit/poolCall.js";

const POOL = "0x00000000000000000000000000000000000000b1";
const QUEUE = "0x00000000000000000000000000000000000000b2";
const STRANGER = "0x00000000000000000000000000000000000000b3";
const HASH = toBeHex(0xabcn, 32);
const OTHER_HASH = toBeHex(0xabdn, 32);

const logOf = (
  address: string,
  name: string,
  args: readonly unknown[],
  transactionHash = HASH,
): PlacedLog => ({
  address,
  ...DARK_POOL_INTERFACE.encodeEventLog(name, args),
  transactionHash,
  blockNumber: 9,
});

const statementWords = (statement: PoolStatement): bigint[] =>
  Array.from({ length: POOL_STATEMENTS[statement].length }, (_, i) =>
    BigInt(1_000 + i),
  );

function openOf(statement: PoolStatement, words: bigint[]): OpenAction {
  const action = {
    proof: "0x00",
    publicInputs: words.map((w) => toBeHex(w, 32)),
    context: {
      submitter: ZeroAddress,
      expiry: 0n,
      record: [0n, 0n] as const,
    },
  };
  const prepared = preparePoolCall(
    POOL,
    statement === "withdraw"
      ? { statement, ...action, intentHash: ZeroHash }
      : { statement, ...action },
  );
  return {
    action: statement,
    call: prepared.call,
    leaves: prepared.commitments.map((c) => c.toBigInt()),
    nullifiers: prepared.nullifiers.map((n) => n.toBigInt()),
    spends: [],
    recipient: statement === "withdraw" ? toBeHex(words[6], 20) : null,
    reserved: null,
    takenOnce: false,
    expiry: 0n,
    txHash: null,
    relayed: true,
    fromBlock: 1,
    internal: false,
    state: "open",
    landedAt: null,
  };
}

const note = (index: bigint, words: readonly bigint[], after = 2) =>
  logOf(POOL, "NewNote", [
    index,
    toBeHex(words[0], 32),
    words[1],
    words.slice(after, after + 5).map((w) => toBeHex(w, 32)),
  ]);

/** The rows the pool logs for `words`: a transfer's payment, then plain notes of seven words, a deposit's split
 *  around its value and asset. */
function outputsOf(statement: PoolStatement, words: bigint[]): PlacedLog[] {
  switch (statement) {
    case "deposit":
      return [note(5n, words.slice(3), 4)];
    case "transfer":
      return [
        logOf(POOL, "NewPrivateMemo", [
          5n,
          toBeHex(words[8], 32),
          words[10],
          words[9],
          words[11],
          words.slice(12, 19).map((w) => toBeHex(w, 32)),
        ]),
        note(6n, words.slice(19)),
      ];
    case "withdraw":
      return [note(5n, words.slice(11))];
    case "join":
      return [note(5n, words.slice(9))];
    case "split":
      return [note(5n, words.slice(8)), note(6n, words.slice(15))];
  }
}

const landed = (statement: PoolStatement, words: bigint[]): PlacedLog[] => [
  ...POOL_STATEMENTS[statement].nullifiers.map((i) =>
    logOf(POOL, "NullifierSpent", [toBeHex(words[i], 32)]),
  ),
  ...outputsOf(statement, words),
  ...(statement === "withdraw"
    ? [
        logOf(POOL, "Withdrawal", [
          toBeHex(words[8], 32),
          toBeHex(words[6], 20),
          ZeroAddress,
        ]),
      ]
    : []),
];

/** The words of each statement that an event shows and that decide where value goes. */
const DECIDING: Record<PoolStatement, readonly number[]> = {
  deposit: [3, 4, 7, 8, 9, 10, 11],
  withdraw: [6, 11, 12, 13, 14, 15, 16, 17],
  transfer: Array.from({ length: 18 }, (_, i) => i + 8),
  join: [9, 10, 11, 12, 13, 14, 15],
  split: Array.from({ length: 14 }, (_, i) => i + 8),
};

describe("the action on chain that has a statement's words", () => {
  for (const statement of Object.keys(DECIDING) as PoolStatement[])
    it(`is a ${statement} only when every output word agrees`, () => {
      const words = statementWords(statement);
      const logs = landed(statement, words);
      expect(landingIn(logs, openOf(statement, words), POOL, QUEUE)).toEqual({
        txHash: HASH,
        blockNumber: 9,
        payout: null,
      });
      for (const i of DECIDING[statement]) {
        const other = words.map((w, j) => (j === i ? w + 100n : w));
        expect(
          landingIn(logs, openOf(statement, other), POOL, QUEUE),
          `word ${i}`,
        ).toEqual(statement === "deposit" ? null : { takenBy: HASH });
      }
    });

  it("is none when no action spent the note, and another when it spent one of two", () => {
    const words = statementWords("join");
    const logs = landed("join", words);
    const unspent = words.map((w, i) => (i === 6 || i === 7 ? w + 100n : w));
    expect(landingIn(logs, openOf("join", unspent), POOL, QUEUE)).toBeNull();
    for (const other of [6, 7]) {
      const half = words.map((w, i) => (i === other ? w + 100n : w));
      expect(landingIn(logs, openOf("join", half), POOL, QUEUE)).toEqual({
        takenBy: HASH,
      });
    }
  });

  it("is not one whose rows another contract logged", () => {
    const words = statementWords("split");
    const logs = landed("split", words).map((l) => ({
      ...l,
      address: STRANGER,
    }));
    expect(landingIn(logs, openOf("split", words), POOL, QUEUE)).toBeNull();
  });

  it("is not one whose outputs came in two transactions", () => {
    const words = statementWords("split");
    const [spent, first, second] = landed("split", words);
    expect(
      landingIn(
        [spent, first, { ...second, transactionHash: OTHER_HASH }],
        openOf("split", words),
        POOL,
        QUEUE,
      ),
    ).toEqual({ takenBy: HASH });
  });
});

describe("what a withdraw paid", () => {
  const events = new Interface([
    "event PayoutBooked(uint256 indexed id, address indexed asset, address indexed recipient, uint256 value, uint256 releaseAt)",
  ]);
  const words = statementWords("withdraw");
  const open = openOf("withdraw", words);
  const [spent, change, closed] = landed("withdraw", words);
  const recipient = open.recipient as string;
  const booked = (
    address: string,
    id: bigint,
    value: bigint,
    to = recipient,
  ): PlacedLog => ({
    address,
    ...events.encodeEventLog("PayoutBooked", [id, STRANGER, to, value, 77n]),
    transactionHash: HASH,
    blockNumber: 9,
  });
  const others = [
    logOf(POOL, "NullifierSpent", [toBeHex(1n, 32)]),
    booked(QUEUE, 3n, 40n),
    logOf(POOL, "Withdrawal", [toBeHex(1n, 32), recipient, ZeroAddress]),
  ];
  const payout = (logs: readonly PlacedLog[]) => {
    const seen = landingIn(logs, open, POOL, QUEUE);
    if (seen === null || "takenBy" in seen) throw new Error("it did not land");
    return seen.payout;
  };

  it("reads the queue's booking of this withdraw and no other in the transaction", () => {
    expect(
      payout([
        ...others,
        spent,
        change,
        booked(STRANGER, 4n, 41n, STRANGER),
        booked(QUEUE, 5n, 42n),
        closed,
        booked(QUEUE, 6n, 43n),
      ]),
    ).toMatchObject({ id: 5n, value: 42n, releaseAt: 77n });
    expect(payout([spent, change, closed, ...others])).toBeNull();
  });

  it("does not vouch for one booked in another queue than the pool's", () => {
    expect(payout([spent, change, booked(STRANGER, 5n, 42n), closed])).toBe(
      "unknown",
    );
  });
});
