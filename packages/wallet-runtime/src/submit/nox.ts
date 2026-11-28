import { checkpointGasHeadroom, howlPaymentSource } from "@hisoka/adaptors";
import { getBytes, type ContractRunner } from "ethers";
import { DARK_POOL_INTERFACE } from "../abi.js";
import { invalidResponse } from "../chain/rpc.js";
import { describeCause, WalletRuntimeError } from "../errors.js";
import type {
  FeeWithdrawProver,
  PoolCall,
  SubmissionContext,
  SubmissionOutcome,
  SubmitterPort,
} from "./ports.js";

/**
 * The members of nox-client's `executePaid` options this submitter sets, copied structurally because the
 * package that exports `executePaid` is not published yet. A fee source from `@hisoka/adaptors`
 * (`howlPaymentSource`) already has the `payment` shape.
 */
export interface NoxPaidOptions {
  readonly chainId: bigint;
  readonly entryPoint: string;
  readonly action: {
    readonly target: string;
    readonly data: Uint8Array;
    readonly gasLimit?: bigint;
  };
  readonly payment: {
    readonly adapter: string;
    readonly feeAsset: string;
    readonly paymentId: Uint8Array;
    readonly gasLimit: bigint;
    readonly paymentDataLength: number;
    checkAction?(action: { readonly data: Uint8Array }): void;
    buildPaymentData(args: {
      readonly executionId: Uint8Array;
      readonly amount: bigint;
      readonly feeAsset: string;
    }): Promise<Uint8Array>;
  };
  readonly maxTotalFee: bigint;
  readonly intentSalt: Uint8Array;
  readonly preflight: {
    call(
      tx: {
        readonly from?: string;
        readonly to: string;
        readonly data: string;
        readonly gas?: bigint;
        readonly gasPrice?: bigint;
      },
      block: bigint | "latest",
    ): Promise<string>;
    estimateGas(tx: {
      readonly from: string;
      readonly to: string;
      readonly data: string;
    }): Promise<bigint>;
  };
  readonly pending?: {
    readonly executionId: string;
    readonly validUntilUnix: bigint;
  };
}

/** `executePaid`'s result union, the members this submitter reads. */
export type NoxPaidResult =
  | {
      readonly status: "settled";
      readonly executionId: string;
      readonly transactionHash: string;
      readonly blockNumber: bigint;
    }
  | {
      readonly status: "paid-action-failed";
      readonly executionId: string;
      readonly transactionHash: string;
      readonly blockNumber: bigint;
      readonly returnPrefixHash: string;
    }
  | { readonly status: "dry-run"; readonly executionId: string }
  | {
      readonly status: "not-paid";
      readonly stage: string;
      readonly code: string;
      readonly detail: string;
    }
  | {
      readonly status: "unknown";
      readonly executionId: string | null;
      readonly validUntilUnix: bigint | null;
      readonly detail: string;
    };

/** The app binds this to nox-client: `{ execute: (o) => executePaid(client, o) }`. */
export interface NoxPaidExecutor {
  execute(options: NoxPaidOptions): Promise<NoxPaidResult>;
}

export interface NoxSubmitterDeps {
  readonly executor: NoxPaidExecutor;
  readonly chainId: bigint;
  readonly entryPoint: string;
  /** The `HowlPaymentAdapter` instance built on `withdraw`; its `MULTISIG()` is read through `preflight`. */
  readonly paymentAdapter: string;
  /** Overrides the payment gas limit derived from the withdraw verifier profile. */
  readonly paymentGasLimit?: bigint;
  readonly maxTotalFee: bigint;
  /** Kept with the plan and reused on every retry of the same action. */
  readonly intentSalt: Uint8Array;
  readonly preflight: NoxPaidOptions["preflight"];
  /**
   * The paid action's gas limit. When omitted it is the preflight estimate plus the checkpoint headroom at the
   * pool's leaf count, as `DirectSubmitter` sends.
   */
  readonly actionGasLimit?: bigint;
}

/** Serves the payment source's adapter-kind read from the same `eth_call` port the paid execution preflights with. */
function preflightRunner(
  preflight: NoxPaidOptions["preflight"],
): ContractRunner {
  return {
    provider: null,
    call: async (tx) => {
      if (typeof tx.to !== "string" || typeof tx.data !== "string") {
        throw new WalletRuntimeError(
          "SUBMIT_FAILED",
          "the payment adapter read needs a plain address and calldata",
          { stage: "payment" },
        );
      }
      return preflight.call({ to: tx.to, data: tx.data }, "latest");
    },
  };
}

/** The resume token of an `unknown` paid result. */
export function encodeNoxResume(pending: {
  readonly executionId: string;
  readonly validUntilUnix: bigint;
}): string {
  return JSON.stringify({
    executionId: pending.executionId,
    validUntilUnix: pending.validUntilUnix.toString(),
  });
}

export function decodeNoxResume(
  token: string,
): { readonly executionId: string; readonly validUntilUnix: bigint } | null {
  try {
    const raw = JSON.parse(token) as {
      executionId?: unknown;
      validUntilUnix?: unknown;
    };
    if (
      typeof raw.executionId !== "string" ||
      !/^0x[0-9a-fA-F]{64}$/.test(raw.executionId) ||
      typeof raw.validUntilUnix !== "string" ||
      !/^\d+$/.test(raw.validUntilUnix)
    ) {
      return null;
    }
    return {
      executionId: raw.executionId,
      validUntilUnix: BigInt(raw.validUntilUnix),
    };
  } catch {
    return null;
  }
}

/**
 * Sends a pool call as a Nox paid action. The fee is a withdraw from a separate fee note, leased with the
 * action's inputs and never one of them, and proved by the pipeline only once the quote names the
 * execution id it must bind, at no more than `maxTotalFee`. An `unknown` result carries the execution id and
 * validity in its resume token; the pipeline journals it and keeps the plan's notes leased until
 * `validUntilUnix`, so a new action cannot pay a second fee for the same notes while the first can still land.
 * The action's gas limit carries the checkpoint headroom: an action estimated with nothing pending can fall due
 * before it lands, and one that then runs out of gas still pays its fee.
 */
export class NoxSubmitter implements SubmitterPort {
  readonly sender = "relayer" as const;
  /** Unknown executions to resume, by the plan that sent them: another action must never inherit one. */
  readonly #pending = new Map<
    string,
    { readonly executionId: string; readonly validUntilUnix: bigint }
  >();

  constructor(private readonly deps: NoxSubmitterDeps) {}

  /** The fee source for one action: its leased fee note, proved through the runtime's pipeline. */
  #paymentFrom(fee: FeeWithdrawProver): NoxPaidOptions["payment"] {
    const asset = fee.assetId.toBigInt();
    return howlPaymentSource({
      adapter: this.deps.paymentAdapter,
      runner: preflightRunner(this.deps.preflight),
      feeAsset: `0x${asset.toString(16).padStart(40, "0")}`,
      feeNoteNullifier: `0x${fee.nullifier.toBigInt().toString(16).padStart(64, "0")}`,
      feeNoteValue: fee.value,
      proveFeeWithdraw: async (amount, recipient, intentHash) => {
        if (amount > this.deps.maxTotalFee) {
          throw new WalletRuntimeError(
            "QUOTE_REJECTED",
            `the quoted fee ${amount} is above this submitter's maxTotalFee ${this.deps.maxTotalFee}; the fee withdraw is not proved`,
            {
              field: "amount",
              expected: `<= ${this.deps.maxTotalFee}`,
              actual: amount.toString(),
            },
          );
        }
        const proof = await fee.prove(amount, recipient, intentHash);
        return { proof: proof.proof, publicInputs: proof.publicInputs };
      },
      ...(this.deps.paymentGasLimit === undefined
        ? {}
        : { gasLimit: this.deps.paymentGasLimit }),
    });
  }

  /**
   * Resumes, on the next submit for `planId`, the paid execution an earlier run of that plan left `unknown`.
   * Only a caller that submits again under the same plan id reaches it: the pipeline gives every action a new
   * plan id and relies on the lease kept until `validUntilUnix` instead.
   */
  resume(planId: string, token: string): boolean {
    const pending = decodeNoxResume(token);
    if (pending === null) return false;
    this.#pending.set(planId, pending);
    return true;
  }

  async submit(
    call: PoolCall,
    context: SubmissionContext,
  ): Promise<SubmissionOutcome> {
    if (context.fee === undefined) {
      return {
        status: "not-sent",
        stage: "payment",
        detail: `plan ${context.planId} leased no fee note, so nothing can pay the relayer`,
      };
    }
    let payment: NoxPaidOptions["payment"];
    try {
      payment = this.#paymentFrom(context.fee);
    } catch (cause) {
      return {
        status: "not-sent",
        stage: "payment",
        detail: `the fee note cannot pay: ${describeCause(cause)}`,
      };
    }
    const pending = this.#pending.get(context.planId);
    let gasLimit = this.deps.actionGasLimit;
    if (gasLimit === undefined) {
      try {
        gasLimit = await this.#actionGasLimit(call);
      } catch (cause) {
        // A resumed execution may already have spent these inputs; executePaid settles it from the chain.
        if (pending === undefined) {
          return {
            status: "not-sent",
            stage: "gas",
            detail: `gas limit for the paid action: ${describeCause(cause)}`,
          };
        }
      }
    }
    const result = await this.deps.executor.execute({
      chainId: this.deps.chainId,
      entryPoint: this.deps.entryPoint,
      action: {
        target: call.to,
        data: getBytes(call.data),
        ...(gasLimit === undefined ? {} : { gasLimit }),
      },
      payment,
      maxTotalFee: this.deps.maxTotalFee,
      intentSalt: this.deps.intentSalt,
      preflight: this.deps.preflight,
      ...(pending === undefined ? {} : { pending }),
    });
    if (result.status !== "unknown") this.#pending.delete(context.planId);
    switch (result.status) {
      case "settled":
        return {
          status: "included",
          txHash: result.transactionHash,
          blockNumber: Number(result.blockNumber),
        };
      case "paid-action-failed":
        return {
          status: "reverted",
          txHash: result.transactionHash,
          blockNumber: Number(result.blockNumber),
          reason: `the fee was paid and the action failed (return prefix ${result.returnPrefixHash})`,
        };
      case "dry-run":
        return {
          status: "not-sent",
          stage: "dry-run",
          detail: `execution ${result.executionId} was simulated only`,
        };
      case "not-paid":
        return {
          status: "not-sent",
          stage: result.stage,
          detail: `${result.code}: ${result.detail}`,
        };
      case "unknown":
        return {
          status: "unknown",
          detail: result.detail,
          resumeToken:
            result.executionId === null || result.validUntilUnix === null
              ? null
              : encodeNoxResume({
                  executionId: result.executionId,
                  validUntilUnix: result.validUntilUnix,
                }),
        };
    }
  }

  /** The action estimated from the EntryPoint (the pool reads no caller on a spend) plus the checkpoint headroom. */
  async #actionGasLimit(call: PoolCall): Promise<bigint> {
    const [estimate, count] = await Promise.all([
      this.deps.preflight.estimateGas({
        from: this.deps.entryPoint,
        to: call.to,
        data: call.data,
      }),
      this.deps.preflight.call(
        {
          to: call.to,
          data: DARK_POOL_INTERFACE.encodeFunctionData("getNextLeafIndex"),
        },
        "latest",
      ),
    ]);
    const [leafCount] = DARK_POOL_INTERFACE.decodeFunctionResult(
      "getNextLeafIndex",
      count,
    );
    if (typeof leafCount !== "bigint") {
      invalidResponse("preflight getNextLeafIndex", leafCount, "is not a uint");
    }
    return estimate + checkpointGasHeadroom(leafCount);
  }
}
