/** What the pool's logs say an action did, and in which transaction: how a client tells that its own action is on chain
 *  whoever sent it, and what a withdraw paid. */
import { getAddress, Interface, ZeroAddress } from "ethers";
import { DARK_POOL_INTERFACE, EVENT_TOPICS } from "../abi.js";
import { POOL_STATEMENTS } from "../submit/poolCall.js";
import type { FeePayment, Landing, OpenAction, QueuedPayout } from "./rows.js";

/** A log row with the transaction it came in. */
export interface PlacedLog {
  readonly address: string;
  readonly topics: readonly string[];
  readonly data: string;
  readonly transactionHash: string;
  readonly blockNumber: number;
}

/** The transaction of another action that spent a note of the one looked for. */
export interface TakenBy {
  readonly takenBy: string;
  /** Whether it did just what the one looked for does. */
  readonly alike?: true;
}

export const isoTime = (unix: bigint): string =>
  new Date(Number(unix) * 1000).toISOString();

const QUEUE = new Interface([
  "event PayoutBooked(uint256 indexed id, address indexed asset, address indexed recipient, uint256 value, uint256 releaseAt)",
]);
const BOOKED = QUEUE.getEvent("PayoutBooked")?.topicHash;
/** The indexed place of the payee in `Withdrawal`. */
const PAYEE_TOPIC = 2;

const addressIn = (topic: string | undefined): string =>
  getAddress(`0x${(topic ?? "").slice(-40).padStart(40, "0")}`);

/** The words of an output the pool logged, in the order its statement names them; null for any other row. */
function outputIn(log: PlacedLog): bigint[] | null {
  const memo = log.topics[0] === EVENT_TOPICS.NewPrivateMemo;
  if (!memo && log.topics[0] !== EVENT_TOPICS.NewNote) return null;
  const { args } = DARK_POOL_INTERFACE.parseLog({
    topics: [...log.topics],
    data: log.data,
  }) ?? { args: null };
  if (args === null) return null;
  return [
    args.commitment,
    args.ephemeralPK_x,
    ...(memo ? [args.tag, args.cekWrap] : []),
    ...(args.packedCiphertext as string[]),
  ].map((w) => BigInt(w as string | bigint));
}

/** The nullifiers and the outputs of `action`'s own statement, each output the words the pool logs for it. A deposit's
 *  value and asset stand between two of them; everywhere else an output runs to the next one, or to the end. */
function effectsOf({ action, call }: OpenAction): {
  readonly nullifiers: readonly bigint[];
  readonly outputs: readonly string[];
} {
  const words = (
    DARK_POOL_INTERFACE.parseTransaction({ data: call.data })
      ?.args[1] as string[]
  ).map(BigInt);
  const { leaves, nullifiers } = POOL_STATEMENTS[action];
  return {
    nullifiers: nullifiers.map((i) => words[i]),
    outputs: leaves.map((at, i) =>
      (action === "deposit"
        ? [...words.slice(at, at + 2), ...words.slice(at + 4)]
        : words.slice(at, leaves[i + 1])
      ).join(),
    ),
  };
}

/**
 * Where `action` landed among `logs`, or null when it did not. One transaction has to spend its notes, insert every
 * output of it, word for word, and a withdraw has to pay its own payee: two spends of one note can share a change leaf, and only one of
 * them lands. When that was the other one, the answer names its transaction.
 */
export function landingIn(
  logs: readonly PlacedLog[],
  action: OpenAction,
  pool: string,
  queue: string,
): Landing | TakenBy | null {
  const { nullifiers, outputs } = effectsOf(action);
  const byTransaction = new Map<string, PlacedLog[]>();
  for (const log of logs) {
    const rows = byTransaction.get(log.transactionHash) ?? [];
    rows.push(log);
    byTransaction.set(log.transactionHash, rows);
  }
  let taken: TakenBy | null = null;
  for (const [txHash, rows] of byTransaction) {
    const own = rows.filter((l) => getAddress(l.address) === getAddress(pool));
    const spent = new Set(
      own.flatMap((l) =>
        l.topics[0] === EVENT_TOPICS.NullifierSpent
          ? [BigInt(l.topics[1] ?? 0)]
          : [],
      ),
    );
    const minted = new Set(own.map((l) => outputIn(l)?.join()));
    const paid =
      action.recipient === null ||
      own.some(
        (l) =>
          l.topics[0] === EVENT_TOPICS.Withdrawal &&
          addressIn(l.topics[PAYEE_TOPIC]) === action.recipient,
      );
    if (
      !nullifiers.every((n) => spent.has(n)) ||
      !outputs.every((words) => minted.has(words)) ||
      !paid
    ) {
      if (action.nullifiers.some((n) => spent.has(n)))
        taken = { takenBy: txHash };
      continue;
    }
    // At or before the block a source showed the notes unspent at, it is an earlier action the source had hidden.
    if (
      action.unspentAt !== undefined &&
      rows[0].blockNumber <= action.unspentAt &&
      txHash !== action.txHash
    ) {
      taken = { takenBy: txHash, alike: true };
      continue;
    }
    return {
      txHash,
      blockNumber: rows[0].blockNumber,
      payout:
        action.recipient === null
          ? null
          : payoutIn(rows, action, action.recipient, pool, queue),
      ...(action.fee === undefined ? {} : { fee: feeIn(action.fee, own) }),
    };
  }
  return taken;
}

/** The fee this transaction took from the wallet's note: the quote whose change leaf it inserted, or 0. */
const feeIn = ({ quotes }: FeePayment, own: readonly PlacedLog[]): bigint => {
  const leaves = new Set(own.map((l) => outputIn(l)?.[0]));
  return quotes.find(({ change }) => leaves.has(change))?.fee ?? 0n;
};

export const isTaken = (seen: Landing | TakenBy | null): seen is TakenBy =>
  seen !== null && "takenBy" in seen;

/** The payout this transaction booked for `recipient`. The pool books between the nullifier's event and the withdraw's
 *  own, so another withdraw in the same transaction never counts. One booked in another queue than the pool's is not
 *  vouched for. */
function payoutIn(
  rows: readonly PlacedLog[],
  { nullifiers }: OpenAction,
  recipient: string,
  pool: string,
  queue: string,
): QueuedPayout | null | "unknown" {
  let open = false;
  let elsewhere = false;
  for (const log of rows) {
    if (getAddress(log.address) === getAddress(pool)) {
      if (log.topics[0] === EVENT_TOPICS.NullifierSpent)
        open = nullifiers.includes(BigInt(log.topics[1] ?? 0));
      else if (log.topics[0] === EVENT_TOPICS.Withdrawal) open = false;
      continue;
    }
    if (!open || log.topics[0] !== BOOKED) continue;
    const [id, asset, to, value, releaseAt] = QUEUE.decodeEventLog(
      "PayoutBooked",
      log.data,
      log.topics,
    ) as unknown as [bigint, string, string, bigint, bigint];
    if (to !== recipient) continue;
    if (
      queue === ZeroAddress ||
      getAddress(log.address) !== getAddress(queue)
    ) {
      elsewhere = true;
      continue;
    }
    return { queue: getAddress(queue), id, asset, recipient, value, releaseAt };
  }
  return elsewhere ? "unknown" : null;
}

/** What waits after a withdraw and how to get it. */
export const bookedLine = ({ queue, id, value, releaseAt }: QueuedPayout) =>
  `${value} waits in exit queue ${queue} as payout ${id} until ${isoTime(releaseAt)}; from then anyone may call release(${id}) there to pay it out`;
