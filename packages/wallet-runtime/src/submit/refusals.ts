// Read by the page as well as by the wallet in its worker: no note code may be imported here.

/** The revert payload a node attaches to an `eth_call` error, wherever its client library put it. */
export function revertData(error: unknown): string | null {
  const seen = new Set<unknown>();
  let current: unknown = error;
  while (
    typeof current === "object" &&
    current !== null &&
    !seen.has(current)
  ) {
    seen.add(current);
    const data = (current as { readonly data?: unknown }).data;
    if (typeof data === "string" && /^0x[0-9a-fA-F]*$/.test(data)) return data;
    if (typeof data === "object" && data !== null) {
      const nested = (data as { readonly data?: unknown }).data;
      if (typeof nested === "string" && /^0x[0-9a-fA-F]*$/.test(nested))
        return nested;
    }
    current =
      (current as { readonly error?: unknown }).error ??
      (current as { readonly cause?: unknown }).cause;
  }
  return null;
}

/** The user refused to sign: EIP-1193 `4001`, or ethers' `ACTION_REJECTED`. The account could not take the request at
 *  all: EIP-1193 `4100` (not authorised), `4200` (not supported), `4900` and `4901` (disconnected), `-32602` (its network changed under the request) and `-32002` (busy
 *  with an earlier request). Nothing was broadcast after any of them. */
const UNSENT_CODES: ReadonlySet<unknown> = new Set([
  4001,
  "ACTION_REJECTED",
  4100,
  4200,
  4900,
  4901,
  -32002,
  -32602,
]);

/** Whether the account turned the request down before it signed, wherever a client library put the code. */
export function isDeclined(error: unknown): boolean {
  const seen = new Set<unknown>();
  let current: unknown = error;
  while (
    typeof current === "object" &&
    current !== null &&
    !seen.has(current)
  ) {
    seen.add(current);
    if (UNSENT_CODES.has((current as { readonly code?: unknown }).code))
      return true;
    current =
      (current as { readonly error?: unknown }).error ??
      (current as { readonly cause?: unknown }).cause;
  }
  return false;
}
