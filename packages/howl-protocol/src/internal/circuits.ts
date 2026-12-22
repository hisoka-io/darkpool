import { ProtocolParseError } from "../errors.js";

/**
 * Every circuit whose proof a verifier contract checks: DarkPool's six (in its circuit id order), one side of a Kage
 * settlement, the keystore's two mutations and the validity of a new compliance key. A rule circuit proves its
 * family's statement, so it shares its family's id here.
 */
export const CIRCUIT_IDS = Object.freeze([
  "deposit",
  "withdraw",
  "transfer",
  "join",
  "split",
  "posting",
  "kage_side",
  "keystore_register",
  "keystore_rotate",
  "compliance_key",
] as const);

export type CircuitId = (typeof CIRCUIT_IDS)[number];

/** The public-input count each circuit's verifier checks (its N_PUBLIC). */
const PUBLIC_INPUT_COUNT_BY_CIRCUIT: Readonly<Record<CircuitId, number>> =
  Object.freeze({
    deposit: 12,
    withdraw: 18,
    transfer: 26,
    join: 16,
    split: 22,
    posting: 10,
    kage_side: 34,
    keystore_register: 6,
    keystore_rotate: 12,
    compliance_key: 2,
  });

export function parseCircuitIdAtPath(value: unknown, path: string): CircuitId {
  if (
    typeof value !== "string" ||
    !CIRCUIT_IDS.some((circuit) => circuit === value)
  ) {
    throw new ProtocolParseError(
      "INVALID_CIRCUIT_ID",
      path,
      "expected a supported circuit id",
    );
  }
  return value as CircuitId;
}

export function parseCircuitId(value: unknown): CircuitId {
  return parseCircuitIdAtPath(value, "$");
}

export function publicInputCountForCircuit(circuit: CircuitId): number {
  return PUBLIC_INPUT_COUNT_BY_CIRCUIT[circuit];
}
