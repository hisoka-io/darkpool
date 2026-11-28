import {
  PAD_TIERS,
  serializeStatePayload,
  type ParsedStatePayload,
  type UnspentNote,
} from "@hisoka/pss-client";

/**
 * A candidate PSS layout for the spend set and path stub, and the note capacity it leaves in each padding tier.
 *
 * Today's `parseUnspentNote` drops unknown keys inside a note entry, so a per-note field there would be lost on
 * the first merge by a current client. The candidate therefore rides a new top-level key, which current clients
 * carry verbatim (`ParsedStatePayload.extra`), keyed by leaf index.
 */
export const NOTE_SPEND_KEY = "noteSpend";

/** Where the note's content key comes from. Both forms are public or seed-derived; psi and the CEK stay off PSS. */
export type CekSource =
  | { readonly kind: "self"; readonly index: number }
  | {
      readonly kind: "memo";
      readonly address: number;
      readonly ephX: string;
      readonly cekWrap: string;
    };

export interface NoteSpendRecord {
  /** The 10-sibling path stub, as `stubJsonHex` (string[]) or `stubBase64` (string). */
  readonly stub?: readonly string[] | string;
  readonly parents?: string;
  readonly noteType?: number;
  readonly conditionsHash?: string;
  readonly cek?: CekSource;
}

const LENGTH_PREFIX_BYTES = 4;

export function payloadBytes(payload: ParsedStatePayload): number {
  return new TextEncoder().encode(serializeStatePayload(payload)).length;
}

/** The payload with `notes` and, when given, one spend record per note under `NOTE_SPEND_KEY`. */
export function withNotes(
  base: ParsedStatePayload,
  notes: readonly UnspentNote[],
  spend?: (note: UnspentNote) => NoteSpendRecord,
): ParsedStatePayload {
  const extra: Record<string, unknown> = { ...base.extra };
  if (spend !== undefined) {
    const records: Record<string, NoteSpendRecord> = {};
    for (const n of notes) records[String(n.leafIndex)] = spend(n);
    extra[NOTE_SPEND_KEY] = records;
  }
  return { known: { ...base.known, unspentNotes: notes }, extra };
}

/**
 * The most notes whose payload still fits `tier` (plaintext tier bytes, length prefix included). `layout(n)` must
 * grow monotonically in n. Binary search over [0, upper].
 */
export function capacity(
  layout: (n: number) => ParsedStatePayload,
  tier: number,
  upper: number,
): number {
  if (!PAD_TIERS.includes(tier)) {
    throw new RangeError(
      `${tier} is not a PSS padding tier (${PAD_TIERS.join(", ")})`,
    );
  }
  const fits = (n: number): boolean =>
    payloadBytes(layout(n)) + LENGTH_PREFIX_BYTES <= tier;
  if (!fits(0)) return 0;
  if (fits(upper)) {
    throw new RangeError(
      `capacity at tier ${tier} exceeds the search bound ${upper}`,
    );
  }
  let lo = 0;
  let hi = upper;
  while (hi - lo > 1) {
    const mid = Math.floor((lo + hi) / 2);
    if (fits(mid)) lo = mid;
    else hi = mid;
  }
  return lo;
}
