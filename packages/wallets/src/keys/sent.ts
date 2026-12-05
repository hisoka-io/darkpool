import { cekFor, openNote, type OpenedNote } from "../note/cipher.js";
import { type AffinePoint, fixedBase } from "../note/grumpkin.js";
import {
  openSenderRecord,
  type SenderRecord,
  senderRecord,
} from "../note/record.js";
import type { FullViewingKey } from "./account.js";
import { paymentEphemeral, transactionSecrets } from "./ephemeral.js";

export class SentHistoryError extends Error {
  constructor(message: string) {
    super(`sent history: ${message}`);
    this.name = "SentHistoryError";
  }
}

/**
 * What a sender record is keyed by. A spend's anchor is its first input nullifier and, when it pays no one, its
 * first output leaf in statement order (withdraw's change, split's first output, join's output); a deposit's is its
 * leaf; a posting's is its posted core.
 */
export type RecordAnchor =
  | { kind: "spend"; firstNullifier: bigint; firstOutputLeaf: bigint }
  | { kind: "deposit"; leaf: bigint }
  | { kind: "posting"; core: bigint };

function anchorWords(anchor: RecordAnchor): { anchor: bigint; own: bigint } {
  switch (anchor.kind) {
    case "spend":
      return { anchor: anchor.firstNullifier, own: anchor.firstOutputLeaf };
    case "deposit":
      return { anchor: anchor.leaf, own: anchor.leaf };
    case "posting":
      return { anchor: anchor.core, own: anchor.core };
    default: {
      const unknown: never = anchor;
      throw new SentHistoryError(`unknown anchor ${String(unknown)}`);
    }
  }
}

export interface RecordedPayment {
  readonly leaf: bigint;
  readonly payeeViewX: bigint;
}

/** The action's 64-byte sender record: the payee's `V_d.x` under the `ovk` stream for a payment, otherwise the filler
 *  that reads like one. Only a spend pays anyone. */
export async function writeSenderRecord(
  fvk: FullViewingKey,
  anchor: RecordAnchor,
  payment: RecordedPayment | null,
): Promise<SenderRecord> {
  if (payment !== null && anchor.kind !== "spend")
    throw new SentHistoryError(`a ${anchor.kind} pays no one`);
  const { anchor: a, own } = anchorWords(anchor);
  return senderRecord(
    fvk.ovk,
    a,
    payment === null ? own : payment.leaf,
    payment === null ? null : payment.payeeViewX,
  );
}

export type SenderRecordReading =
  | { readonly kind: "payment"; readonly payeeViewX: bigint }
  | { readonly kind: "filler" }
  | { readonly kind: "foreign" };

/** Reads an action's record under the wallet's `ovk`, trying the payment output's leaf when the action has one. */
export async function readSenderRecord(
  fvk: FullViewingKey,
  anchor: RecordAnchor,
  paymentLeaf: bigint | null,
  record: SenderRecord,
): Promise<SenderRecordReading> {
  const { anchor: a, own } = anchorWords(anchor);
  const opened = await openSenderRecord(fvk.ovk, a, paymentLeaf ?? own, record);
  if (opened === "foreign") return { kind: "foreign" };
  return opened.payeeX === null
    ? { kind: "filler" }
    : { kind: "payment", payeeViewX: opened.payeeX };
}

/** A payment output as the chain shows it. */
export interface PaymentRow {
  readonly leaf: bigint;
  readonly ephX: bigint;
  readonly ciphertext: bigint[];
}

export interface SentPayment {
  readonly opened: OpenedNote;
  readonly payeeViewX: bigint;
  readonly eph: bigint;
}

/**
 * Re-reads a payment this wallet sent, from the seed and chain data alone: the record gives the payee's `V_d.x`,
 * which with `nf_0` rebuilds the payment ephemeral, its CEK and the note (payee owner and `NK_d.x` included).
 * Returns null when the record is a filler; refuses a record or row this wallet did not write.
 */
export async function recoverSentPayment(
  fvk: FullViewingKey,
  firstNullifier: bigint,
  output: bigint,
  row: PaymentRow,
  record: SenderRecord,
  cMint: AffinePoint,
): Promise<SentPayment | null> {
  const reading = await readSenderRecord(
    fvk,
    { kind: "spend", firstNullifier, firstOutputLeaf: row.leaf },
    row.leaf,
    record,
  );
  if (reading.kind === "foreign")
    throw new SentHistoryError(
      `the record of the spend of 0x${firstNullifier.toString(16)} was not written under this ovk`,
    );
  if (reading.kind === "filler") return null;
  const tx = await transactionSecrets(fvk, firstNullifier);
  const eph = await paymentEphemeral(tx, output, reading.payeeViewX);
  if ((await fixedBase(eph)).x !== row.ephX)
    throw new SentHistoryError(
      `output ${output} of the spend of 0x${firstNullifier.toString(16)} was not minted under this wallet's ephemeral`,
    );
  const opened = await openNote(await cekFor(eph, cMint), cMint.x, {
    ciphertext: row.ciphertext,
    leaf: row.leaf,
  });
  return { opened, payeeViewX: reading.payeeViewX, eph };
}
