import type {
  PaidExits,
  PaidOrder,
  PaidResult,
} from "@hisoka/wallet-runtime/client";

/** What an exit's settlement, a refusal or an open result looks like in `@hisoka-io/nox-client`. */
export type MeshResult =
  | {
      readonly status: "settled" | "paid-action-failed";
      readonly transactionHash: string;
      readonly blockNumber: bigint;
    }
  | { readonly status: "dry-run" }
  | {
      readonly status: "not-paid";
      readonly stage: Extract<PaidResult, { status: "not-paid" }>["stage"];
      readonly code: string;
      readonly detail: string;
    }
  | {
      readonly status: "unknown";
      readonly executionId: string | null;
      readonly validUntilUnix: bigint | null;
      readonly detail: string;
    };

/** The options of `executePaid` this package sets. */
export interface MeshOptions<P> {
  readonly chainId: bigint;
  readonly entryPoint: string;
  readonly action: PaidOrder["action"];
  readonly payment: PaidOrder["payment"];
  readonly maxTotalFee: bigint;
  readonly intentSalt: Uint8Array;
  readonly preflight: P;
  readonly pending?: {
    readonly executionId: string;
    readonly validUntilUnix: bigint;
  };
}

export interface MeshExitsArgs<C, P> {
  /** `executePaid` of `@hisoka-io/nox-client`: the page brings the package. */
  readonly executePaid: (
    client: C,
    options: MeshOptions<P>,
  ) => Promise<MeshResult>;
  /** A connected `NoxClient`. */
  readonly client: C;
  readonly chainId: bigint;
  /** The `NoxEntryPoint` the pool's payment adapter answers to. */
  readonly entryPoint: string;
  /** `rpcChainReader` over a node of the wallet's choice, for example `transport.rpc`: it simulates the payment, so it
   *  sees both proofs before the exit does. */
  readonly preflight: P;
}

/** The mesh's paid exits as the wallet's paid route. The answers that name a settlement come from the chain. */
export function meshExits<C, P>(args: MeshExitsArgs<C, P>): PaidExits {
  const { executePaid, client, chainId, entryPoint, preflight } = args;
  return {
    async execute({ action, payment, maxFee, salt, pending }) {
      const result = await executePaid(client, {
        chainId,
        entryPoint,
        action,
        payment,
        maxTotalFee: maxFee,
        intentSalt: salt,
        preflight,
        ...(pending === undefined
          ? {}
          : {
              pending: {
                executionId: pending.executionId,
                validUntilUnix: pending.validUntil,
              },
            }),
      });
      switch (result.status) {
        // The payment ran the wallet's own action; what the EntryPoint ran after it is only the pool's checkpoint.
        case "settled":
        case "paid-action-failed":
          return {
            status: "settled",
            txHash: result.transactionHash,
            blockNumber: Number(result.blockNumber),
          };
        case "not-paid":
          return {
            status: "not-paid",
            stage: result.stage,
            detail: `${result.code}: ${result.detail}`,
          };
        case "unknown":
          return {
            status: "unknown",
            detail: result.detail,
            pending:
              result.executionId === null || result.validUntilUnix === null
                ? null
                : {
                    executionId: result.executionId,
                    validUntil: result.validUntilUnix,
                  },
          };
        case "dry-run":
          return {
            status: "not-paid",
            stage: "preflight",
            detail: "the execution was only tried and never sent",
          };
      }
    },
  };
}
