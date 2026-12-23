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
import { isDeclined, revertData } from "./refusals.js";

/** Gas on top of the checkpoint headroom, for storage an action writes first when others land before it. Sepolia charges
 *  far more for new storage than the headroom was measured at: a saved root cost up to 95,000 gas more. Gas not used is
 *  not paid. */
export const NEW_STORAGE_GAS = 250_000n;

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

function errorNameOf(data: string | null): string | null {
  if (data === null || data.length < 10) return null;
  try {
    return DARK_POOL_INTERFACE.parseError(data)?.name ?? null;
  } catch {
    return null;
  }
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
      checkpointGasHeadroom(leafCount) +
      NEW_STORAGE_GAS
    );
  }
}
