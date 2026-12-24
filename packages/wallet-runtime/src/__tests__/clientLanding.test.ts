import { Interface, toBeHex, ZeroAddress } from "ethers";
import { describe, expect, it } from "vitest";
import type { OutputRow, PoolActionRow } from "@hisoka/wallets/state";
import { DARK_POOL_INTERFACE } from "../abi.js";
import {
  actionOnChain,
  payoutOf,
  TransactionNotes,
} from "../client/landing.js";
import { POOL_STATEMENTS, type PoolStatement } from "../submit/poolCall.js";

const POOL = "0x00000000000000000000000000000000000000b1";
const QUEUE = "0x00000000000000000000000000000000000000b2";
const STRANGER = "0x00000000000000000000000000000000000000b3";
const HASH = toBeHex(0xabcn, 32);
const LEAF_INDEX = 5n;

const logOf = (address: string, name: string, args: readonly unknown[]) => ({
  address,
  ...DARK_POOL_INTERFACE.encodeEventLog(name, args),
  transactionHash: HASH,
  blockNumber: 9,
});

const statementWords = (statement: PoolStatement): bigint[] =>
  Array.from({ length: POOL_STATEMENTS[statement].length }, (_, i) =>
    BigInt(1_000 + i),
  );

/** The rows the pool logs for `words`: a transfer's payment, then plain notes of seven words, a deposit's split
 *  around its value and asset. */
function outputsOf(statement: PoolStatement, words: bigint[]): OutputRow[] {
  const at = LEAF_INDEX;
  const own = (from: number, i: bigint, after = from + 2): OutputRow => ({
    kind: "self",
    position: i,
    leafIndex: at + i,
    leaf: words[from],
    ephX: words[from + 1],
    ciphertext: words.slice(after, after + 5),
  });
  switch (statement) {
    case "deposit":
      return [own(3, 0n, 7)];
    case "transfer":
      return [
        {
          kind: "payment",
          position: 0n,
          leafIndex: at,
          leaf: words[8],
          ephX: words[9],
          tag: words[10],
          cekWrap: words[11],
          ciphertext: words.slice(12, 19),
        },
        own(19, 1n),
      ];
    case "withdraw":
      return [own(11, 0n)];
    case "join":
      return [own(9, 0n)];
    case "split":
      return [own(8, 0n), own(15, 1n)];
  }
}

function landed(statement: PoolStatement, words: bigint[]) {
  const nullifiers = POOL_STATEMENTS[statement].nullifiers.map((i) => words[i]);
  const outputs = outputsOf(statement, words);
  const action: PoolActionRow = {
    circuit: statement,
    nullifiers,
    outputs,
    record: null,
  };
  const notes = new TransactionNotes(POOL);
  for (const n of nullifiers)
    notes.note(logOf(POOL, "NullifierSpent", [toBeHex(n, 32)]));
  notes.note(
    logOf(POOL, "NewNote", [
      LEAF_INDEX,
      toBeHex(outputs[0].leaf, 32),
      0n,
      [...Array.from({ length: 5 }, () => toBeHex(0n, 32))],
    ]),
  );
  if (statement === "withdraw")
    notes.note(
      logOf(POOL, "Withdrawal", [
        toBeHex(words[8], 32),
        toBeHex(words[6], 20),
        ZeroAddress,
      ]),
    );
  return { history: { actions: [action] }, notes };
}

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
      const chain = landed(statement, words);
      const tx = { txHash: HASH, blockNumber: 9 };
      expect(
        actionOnChain(statement, words, chain.history, chain.notes),
      ).toEqual({ tx, same: true });
      for (const i of DECIDING[statement]) {
        const other = words.map((w, j) => (j === i ? w + 1n : w));
        expect(
          actionOnChain(statement, other, chain.history, chain.notes),
          `word ${i}`,
        ).toEqual(statement === "deposit" ? null : { tx, same: false });
      }
    });

  it("is none when no action spent the note, and another when it spent one of two", () => {
    const words = statementWords("join");
    const chain = landed("join", words);
    const unspent = words.map((w, i) => (i === 6 || i === 7 ? w + 9n : w));
    expect(
      actionOnChain("join", unspent, chain.history, chain.notes),
    ).toBeNull();
    for (const other of [6, 7]) {
      const half = words.map((w, i) => (i === other ? w + 9n : w));
      expect(
        actionOnChain("join", half, chain.history, chain.notes)?.same,
      ).toBe(false);
    }
  });
});

describe("what a withdraw paid", () => {
  const events = new Interface([
    "event PayoutBooked(uint256 indexed id, address indexed asset, address indexed recipient, uint256 value, uint256 releaseAt)",
  ]);
  const booked = (address: string, id: bigint, value: bigint) => ({
    address,
    ...events.encodeEventLog("PayoutBooked", [
      id,
      STRANGER,
      STRANGER,
      value,
      77n,
    ]),
  });
  const spent = (n: bigint) => logOf(POOL, "NullifierSpent", [toBeHex(n, 32)]);
  const closed = (n: bigint) =>
    logOf(POOL, "Withdrawal", [toBeHex(n, 32), STRANGER, ZeroAddress]);

  it("reads the queue's booking of this withdraw and no other in the transaction", () => {
    const logs = [
      spent(1n),
      booked(QUEUE, 3n, 40n),
      closed(1n),
      spent(2n),
      booked(STRANGER, 4n, 41n),
      booked(QUEUE, 5n, 42n),
      closed(2n),
      booked(QUEUE, 6n, 43n),
    ];
    expect(payoutOf(logs, POOL, QUEUE, 2n, 42n)).toEqual({
      paid: 0n,
      booked: { queue: QUEUE, id: 5n, value: 42n, releaseAt: 77n },
    });
    expect(
      payoutOf(
        [spent(2n), closed(2n), ...logs.slice(0, 3)],
        POOL,
        QUEUE,
        2n,
        42n,
      ),
    ).toEqual({ paid: 42n, booked: null });
  });
});
