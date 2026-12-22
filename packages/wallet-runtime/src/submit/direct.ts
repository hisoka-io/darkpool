import { checkpointGasHeadroom } from "@hisoka/adaptors";
import { DARK_POOL_INTERFACE } from "../abi.js";
import {
  invalidResponse,
  parseQuantity,
  parseSafeNumber,
  type JsonRpc,
} from "../chain/rpc.js";
import { nodeReason } from "../errors.js";
import type {
  PoolCall,
  SubmissionContext,
  SubmissionOutcome,
  SubmissionSender,
  SubmitterPort,
} from "./ports.js";

/** Time for the receipt wait, in milliseconds. */
export interface ReceiptClock {
  now(): number;
  /** Resolves once `ms` of this clock's time has passed. */
  sleep(ms: number): Promise<void>;
}

const WALL_CLOCK: ReceiptClock = {
  now: () => Date.now(),
  sleep: (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
};

export interface DirectSubmitterDeps {
  readonly rpc: JsonRpc;
  /** The account that signs, used as `from` in the simulation. */
  readonly from: string;
  /**
   * An EIP-1193 signer or a relayer: sends the call and returns its transaction hash. A throw counts as "not
   * sent" only when it is a user rejection (EIP-1193 `4001`); any other throw may follow a broadcast.
   */
  readonly sendTransaction: (call: PoolCall) => Promise<string>;
  /** `"wallet"` when `sendTransaction` signs with the user's own account, `"relayer"` when a relayer's. */
  readonly sender: SubmissionSender;
  readonly pollIntervalMs: number;
  readonly receiptTimeoutMs: number;
  /** Times the receipt wait; the wall clock when omitted. */
  readonly clock?: ReceiptClock;
}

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

function errorNameOf(data: string | null): string | null {
  if (data === null || data.length < 10) return null;
  try {
    return DARK_POOL_INTERFACE.parseError(data)?.name ?? null;
  } catch {
    return null;
  }
}

/** The user refused to sign: EIP-1193 `4001`, or ethers' `ACTION_REJECTED`. The account could not take the request at
 *  all: EIP-1193 `4100` (not authorised), `4200` (not supported), `4900` and `4901` (disconnected), and `-32002` (busy
 *  with an earlier request). Nothing was broadcast after any of them. */
const UNSENT_CODES: ReadonlySet<unknown> = new Set([
  4001,
  "ACTION_REJECTED",
  4100,
  4200,
  4900,
  4901,
  -32002,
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

/**
 * Sends a pool call from an app-supplied signer: simulates it at `latest` first, so a call the pool would
 * reject (a stale compliance key, a spent nullifier, an unknown root) is never broadcast and comes back with
 * the pool's error name; then sends it with a gas limit of the estimate plus the checkpoint headroom at the
 * pool's leaf count, and waits for the receipt. The headroom covers a checkpoint that falls due between the
 * estimate and inclusion, which a percentage margin on the estimate does not.
 */
export class DirectSubmitter implements SubmitterPort {
  constructor(private readonly deps: DirectSubmitterDeps) {}

  get sender(): SubmissionSender {
    return this.deps.sender;
  }

  async submit(
    call: PoolCall,
    _context: SubmissionContext,
  ): Promise<SubmissionOutcome> {
    try {
      await this.deps.rpc("eth_call", [
        { from: this.deps.from, to: call.to, data: call.data },
        "latest",
      ]);
    } catch (cause) {
      const data = revertData(cause);
      if (data === null && !/revert/i.test(nodeReason(cause)))
        return {
          status: "not-sent",
          stage: "node",
          detail: `the node did not run the call first: ${nodeReason(cause)}`,
        };
      const errorName = errorNameOf(data);
      return {
        status: "not-sent",
        stage: "simulation",
        detail: `eth_call reverted: ${errorName ?? nodeReason(cause)}`,
        ...(errorName === null ? {} : { errorName }),
      };
    }

    let gas: bigint;
    try {
      gas = await this.#gasLimit(call);
    } catch (cause) {
      return {
        status: "not-sent",
        stage: "gas",
        detail: `gas limit for the pool call: ${nodeReason(cause)}`,
      };
    }
    let txHash: string;
    try {
      txHash = await this.deps.sendTransaction({ ...call, gas });
    } catch (cause) {
      // No node takes a transaction its sender cannot pay for.
      if (isDeclined(cause) || /insufficient funds/i.test(nodeReason(cause))) {
        return {
          status: "not-sent",
          stage: "send",
          detail: nodeReason(cause),
        };
      }
      // The signer may have broadcast before it failed, so the notes stay leased until the sweep settles it.
      return {
        status: "unknown",
        detail: `sending failed after the call may have been broadcast: ${nodeReason(cause)}`,
        resumeToken: null,
      };
    }

    const clock = this.deps.clock ?? WALL_CLOCK;
    const deadline = clock.now() + this.deps.receiptTimeoutMs;
    while (clock.now() < deadline) {
      let receipt: unknown;
      try {
        receipt = await this.deps.rpc("eth_getTransactionReceipt", [txHash]);
      } catch (cause) {
        return {
          status: "unknown",
          detail: `receipt read for ${txHash} failed: ${nodeReason(cause)}`,
          resumeToken: txHash,
        };
      }
      if (typeof receipt === "object" && receipt !== null) {
        const r = receipt as { status?: unknown; blockNumber?: unknown };
        const blockNumber = parseSafeNumber(
          r.blockNumber,
          "receipt.blockNumber",
        );
        return r.status === "0x1"
          ? { status: "included", txHash, blockNumber }
          : {
              status: "reverted",
              txHash,
              blockNumber,
              reason: `receipt status ${String(r.status)}`,
            };
      }
      await clock.sleep(this.deps.pollIntervalMs);
    }
    return {
      status: "unknown",
      detail: `no receipt for ${txHash} within ${this.deps.receiptTimeoutMs}ms`,
      resumeToken: txHash,
    };
  }

  async #gasLimit(call: PoolCall): Promise<bigint> {
    const [estimate, count] = await Promise.all([
      this.deps.rpc("eth_estimateGas", [
        { from: this.deps.from, to: call.to, data: call.data },
        "latest",
      ]),
      this.deps.rpc("eth_call", [
        {
          to: call.to,
          data: DARK_POOL_INTERFACE.encodeFunctionData("getNextLeafIndex"),
        },
        "latest",
      ]),
    ]);
    if (typeof count !== "string" || !/^0x[0-9a-fA-F]*$/.test(count)) {
      invalidResponse("eth_call getNextLeafIndex", count, "is not hex data");
    }
    const [leafCount] = DARK_POOL_INTERFACE.decodeFunctionResult(
      "getNextLeafIndex",
      count,
    );
    if (typeof leafCount !== "bigint") {
      invalidResponse("eth_call getNextLeafIndex", leafCount, "is not a uint");
    }
    return (
      parseQuantity(estimate, "eth_estimateGas") +
      checkpointGasHeadroom(leafCount)
    );
  }
}
