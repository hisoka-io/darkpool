import { fileURLToPath } from "node:url";

/** The circom package whose compiled circuits, keys and key manifest this prover reads. */
export const CIRCUITS_DIR: string =
  process.env.HOWL_CIRCUITS_DIR ??
  fileURLToPath(new URL("../../circuits-circom", import.meta.url));

// The largest circuit proves in seconds; the limit only ends a prover that will never answer.
const DEFAULT_PROVER_TIMEOUT_MS = 600_000;
const MAX_TIMER_MS = 2 ** 31 - 1;

function timeoutFromEnv(text: string | undefined): number {
  if (!text) return DEFAULT_PROVER_TIMEOUT_MS;
  const ms = Number(text);
  if (!Number.isInteger(ms) || ms <= 0 || ms > MAX_TIMER_MS)
    throw new RangeError(
      `HOWL_PROVER_TIMEOUT_MS is '${text}', expected whole milliseconds from 1 to ${MAX_TIMER_MS}`,
    );
  return ms;
}

/** How long one run of the prover binary may take before it is killed. */
export const PROVER_TIMEOUT_MS: number = timeoutFromEnv(
  process.env.HOWL_PROVER_TIMEOUT_MS,
);
