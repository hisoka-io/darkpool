import type { HowlPaymentSource } from "@hisoka/adaptors";

/** One paid execution, for an exit to quote and land: the EntryPoint takes the payment, which runs the wallet's pool
 *  action first, and then runs `action`. */
export interface PaidOrder {
  readonly action: {
    readonly target: string;
    readonly data: Uint8Array;
    readonly gasLimit: bigint;
  };
  readonly payment: HowlPaymentSource;
  /** The most an exit may ask, in the fee token's smallest unit. */
  readonly maxFee: bigint;
  /** 32 bytes, the same on every try of one action: two tries can then never both settle. */
  readonly salt: Uint8Array;
  /** The execution of an earlier try that may still settle. No new quote is asked for until it cannot. */
  readonly pending?: PendingExecution;
}

export interface PendingExecution {
  readonly executionId: string;
  /** Unix seconds. */
  readonly validUntil: bigint;
}

export type PaidResult =
  | {
      readonly status: "settled";
      readonly txHash: string;
      readonly blockNumber: number;
    }
  | {
      readonly status: "not-paid";
      /** Where the last exit asked stopped. One asked before it may have been handed the payment. */
      readonly stage:
        | "precheck"
        | "quote"
        | "fee-cap"
        | "payment"
        | "preflight"
        | "submit"
        | "expired";
      readonly detail: string;
    }
  | {
      readonly status: "unknown";
      readonly detail: string;
      readonly pending: PendingExecution | null;
    };

/** Exits that land a transaction for a fee, for example those of the Nox mesh (`meshExits` of
 *  `@hisoka/nox-transport`). */
export interface PaidExits {
  /** Asks for a quote, has the payment proven for it, simulates it and sends it once. Resolves for everything that can
   *  happen on the way, and a second call with the same salt and payment resumes the first. */
  execute(order: PaidOrder): Promise<PaidResult>;
}

/** The road on which a note of the wallet pays whoever lands its action. */
export interface PaidRoute {
  readonly exits: PaidExits;
  /** The pool's `HowlPaymentAdapter`. */
  readonly adapter: string;
  /** The token the exits take. */
  readonly feeToken: string;
}
