/** What the pool's logs say an action did, and in which transaction: how a client tells that its own action is on chain
 *  whoever sent it, and what a withdraw paid. */
import { getAddress, Interface } from "ethers";
import type {
  OutputRow,
  PoolActionRow,
  PoolHistory,
} from "@hisoka/wallets/state";
import { EVENT_TOPICS } from "../abi.js";
import { POOL_STATEMENTS, type PoolStatement } from "../submit/poolCall.js";
import type { SubmissionOutcome } from "../submit/ports.js";
import { ClientError } from "./errors.js";

export interface ChainTransaction {
  readonly txHash: string;
  readonly blockNumber: number;
}

/** The transactions behind a history's rows, noted from the same logs. */
export interface PoolTransactions {
  readonly ofNullifier: ReadonlyMap<bigint, ChainTransaction>;
  /** By leaf index. */
  readonly ofLeaf: ReadonlyMap<bigint, ChainTransaction>;
  /** The recipient word of each withdraw, by its nullifier. */
  readonly paidTo: ReadonlyMap<bigint, bigint>;
}

export interface ActionOnChain {
  readonly tx: ChainTransaction;
  /** Whether it is the action asked for, in every word that decides what it did. */
  readonly same: boolean;
}

/** A payout the exit queue holds; from `releaseAt` (unix seconds) anyone may call its `release(id)`. */
export interface BookedPayout {
  readonly queue: string;
  readonly id: bigint;
  readonly value: bigint;
  readonly releaseAt: bigint;
}

export interface WithdrawPayout {
  /** What the recipient got in the withdraw's own transaction. */
  readonly paid: bigint;
  /** What waits in the exit queue; null when all of it was paid. */
  readonly booked: BookedPayout | null;
}

interface TransactionLog {
  readonly address: string;
  readonly topics: readonly string[];
  readonly data: string;
}

const EXIT_QUEUE_EVENTS = new Interface([
  "event PayoutBooked(uint256 indexed id, address indexed asset, address indexed recipient, uint256 value, uint256 releaseAt)",
]);

export const isoTime = (unix: bigint): string =>
  new Date(Number(unix) * 1000).toISOString();

/** Notes the transactions of the pool's logs as a history read passes them on. */
export class TransactionNotes implements PoolTransactions {
  readonly ofNullifier = new Map<bigint, ChainTransaction>();
  readonly ofLeaf = new Map<bigint, ChainTransaction>();
  readonly paidTo = new Map<bigint, bigint>();
  readonly #pool: string;

  constructor(pool: string) {
    this.#pool = getAddress(pool);
  }

  note(
    log: TransactionLog & {
      readonly transactionHash: string;
      readonly blockNumber: number;
    },
  ): void {
    const [topic, first, second] = log.topics;
    if (first === undefined || getAddress(log.address) !== this.#pool) return;
    const tx = { txHash: log.transactionHash, blockNumber: log.blockNumber };
    if (topic === EVENT_TOPICS.NullifierSpent)
      this.ofNullifier.set(BigInt(first), tx);
    else if (
      topic === EVENT_TOPICS.NewNote ||
      topic === EVENT_TOPICS.NewPrivateMemo
    )
      this.ofLeaf.set(BigInt(first), tx);
    else if (topic === EVENT_TOPICS.Withdrawal && second !== undefined)
      this.paidTo.set(BigInt(first), BigInt(second));
  }
}

const outputWords = (o: OutputRow): bigint[] =>
  o.kind === "payment"
    ? [o.leaf, o.ephX, o.tag, o.cekWrap, ...o.ciphertext]
    : [o.leaf, o.ephX, ...o.ciphertext];

/** The statement's words the pool logs with its outputs: a deposit's value and asset stand between two of them, every
 *  other statement ends with them. */
const mintedWords = (
  statement: PoolStatement,
  words: readonly bigint[],
): bigint[] =>
  statement === "deposit"
    ? [...words.slice(3, 5), ...words.slice(7)]
    : words.slice(POOL_STATEMENTS[statement].leaves[0]);

const equal = (a: readonly bigint[], b: readonly bigint[]): boolean =>
  a.length === b.length && a.every((w, i) => w === b[i]);

/** The recipient word of a withdraw statement. Its value and asset follow from the spent note and the change leaf. */
const RECIPIENT = 6;

function isSame(
  statement: PoolStatement,
  words: readonly bigint[],
  nullifiers: readonly bigint[],
  action: PoolActionRow,
  transactions: PoolTransactions,
): boolean {
  return (
    action.circuit === statement &&
    equal(action.nullifiers, nullifiers) &&
    equal(action.outputs.flatMap(outputWords), mintedWords(statement, words)) &&
    (statement !== "withdraw" ||
      transactions.paidTo.get(nullifiers[0]) === words[RECIPIENT])
  );
}

/**
 * The action on chain that spent a note `words` spends, or for a deposit, which spends none, the one that inserted its
 * outputs; null when the history holds neither. Two withdraws of one value from one note share their change leaf and
 * differ in the recipient alone, so an equal leaf does not make it the same action.
 */
export function actionOnChain(
  statement: PoolStatement,
  words: readonly bigint[],
  history: Pick<PoolHistory, "actions">,
  transactions: PoolTransactions,
): ActionOnChain | null {
  const nullifiers = POOL_STATEMENTS[statement].nullifiers.map((i) => words[i]);
  for (const action of history.actions) {
    const shared = nullifiers.find((n) => action.nullifiers.includes(n));
    const same = isSame(statement, words, nullifiers, action, transactions);
    if (shared === undefined && !same) continue;
    const tx =
      shared === undefined
        ? transactions.ofLeaf.get(action.outputs[0].leafIndex)
        : transactions.ofNullifier.get(shared);
    if (tx === undefined)
      throw new ClientError(
        "CHAIN_STATE",
        `the logs name no transaction for a ${action.circuit} the history holds`,
        { statement },
      );
    return { tx, same };
  }
  return null;
}

/** What a landed withdraw of `value` under `nullifier` paid and booked. The pool books between the nullifier's event
 *  and the withdraw's own, so another withdraw in the same transaction, or a contract that logs the same event, never
 *  counts. */
export function payoutOf(
  logs: readonly TransactionLog[],
  pool: string,
  queue: string,
  nullifier: bigint,
  value: bigint,
): WithdrawPayout {
  let open = false;
  for (const log of logs) {
    const emitter = getAddress(log.address);
    const [topic, first] = log.topics;
    if (emitter === getAddress(pool)) {
      if (topic === EVENT_TOPICS.NullifierSpent)
        open = first !== undefined && BigInt(first) === nullifier;
      else if (topic === EVENT_TOPICS.Withdrawal) open = false;
    } else if (open && emitter === getAddress(queue)) {
      const event = EXIT_QUEUE_EVENTS.parseLog(log);
      if (event === null) continue;
      const booked = {
        queue: emitter,
        id: event.args.id as bigint,
        value: event.args.value as bigint,
        releaseAt: event.args.releaseAt as bigint,
      };
      return { paid: value - booked.value, booked };
    }
  }
  return { paid: value, booked: null };
}

/** What waits after a withdraw and how to get it, or null when nothing does. */
export const bookedLine = ({ booked }: WithdrawPayout): string | null =>
  booked === null
    ? null
    : `${booked.value} waits in exit queue ${booked.queue} as payout ${booked.id} until ${isoTime(booked.releaseAt)}; from then anyone may call release(${booked.id}) there to pay it out`;

export const outcomeText = (
  outcome: Exclude<SubmissionOutcome, { status: "included" }>,
): string =>
  outcome.status === "reverted"
    ? `transaction ${outcome.txHash} reverted: ${outcome.reason}`
    : outcome.status === "unknown"
      ? `sent, outcome unknown: ${outcome.detail}`
      : `not-sent: ${outcome.detail}`;
