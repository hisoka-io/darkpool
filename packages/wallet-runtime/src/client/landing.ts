import { getAddress, Interface, ZeroAddress } from "ethers";
import { DARK_POOL_INTERFACE } from "../abi.js";
import type { Landing, OpenAction, QueuedPayout } from "./rows.js";

/** A log row with the transaction it came in. */
export interface PlacedLog {
  readonly address: string;
  readonly topics: readonly string[];
  readonly data: string;
  readonly transactionHash: string;
  readonly blockNumber: number;
}

const QUEUE = new Interface([
  "event PayoutBooked(uint256 indexed id, address indexed asset, address indexed recipient, uint256 value, uint256 releaseAt)",
]);
const BOOKED = QUEUE.getEvent("PayoutBooked")?.topicHash;
const topicOf = (name: string): string | undefined =>
  DARK_POOL_INTERFACE.getEvent(name)?.topicHash;
const LEAVES = new Set([topicOf("NewNote"), topicOf("NewPrivateMemo")]);
const WITHDRAWAL = topicOf("Withdrawal");
/** The indexed place of a leaf in the two events that insert one, and of the payee in `Withdrawal`. */
const LEAF_TOPIC = 2;
const PAYEE_TOPIC = 2;

const addressIn = (topic: string | undefined): string =>
  getAddress(`0x${(topic ?? "").slice(-40).padStart(40, "0")}`);

/**
 * Where `action` landed among `logs`, or null when it did not. One transaction has to insert every leaf of it, and a
 * withdraw has to pay its own payee: two spends of one note can share a change leaf, and only one of them lands. When
 * that was the other one, the answer is `another`.
 */
export function landingIn(
  logs: readonly PlacedLog[],
  action: OpenAction,
  pool: string,
  queue: string,
): Landing | "another" | null {
  let another = false;
  const byTransaction = new Map<string, PlacedLog[]>();
  for (const log of logs) {
    const rows = byTransaction.get(log.transactionHash) ?? [];
    rows.push(log);
    byTransaction.set(log.transactionHash, rows);
  }
  for (const [txHash, rows] of byTransaction) {
    const own = rows.filter((l) => getAddress(l.address) === getAddress(pool));
    const inserted = new Set(
      own
        .filter((l) => LEAVES.has(l.topics[0]))
        .map((l) => BigInt(l.topics[LEAF_TOPIC] ?? 0)),
    );
    if (!action.leaves.every((leaf) => inserted.has(leaf))) continue;
    if (
      action.recipient !== null &&
      !own.some(
        (l) =>
          l.topics[0] === WITHDRAWAL &&
          addressIn(l.topics[PAYEE_TOPIC]) === action.recipient,
      )
    ) {
      another = true;
      continue;
    }
    return {
      txHash,
      blockNumber: rows[0].blockNumber,
      payout:
        action.recipient === null
          ? null
          : payoutIn(rows, action.recipient, queue),
    };
  }
  return another ? "another" : null;
}

/** The payout this transaction booked for `recipient`. One booked in another queue than the pool's is not vouched for. */
function payoutIn(
  rows: readonly PlacedLog[],
  recipient: string,
  queue: string,
): QueuedPayout | null | "unknown" {
  for (const log of rows) {
    if (log.topics[0] !== BOOKED) continue;
    const [id, asset, to, value, releaseAt] = QUEUE.decodeEventLog(
      "PayoutBooked",
      log.data,
      log.topics,
    ) as unknown as [bigint, string, string, bigint, bigint];
    if (to !== recipient) continue;
    if (queue === ZeroAddress || getAddress(log.address) !== getAddress(queue))
      return "unknown";
    return { queue: getAddress(queue), id, asset, recipient, value, releaseAt };
  }
  return null;
}
