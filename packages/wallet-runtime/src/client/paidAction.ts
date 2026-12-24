import { getAddress, getBytes, hexlify, toBeHex, ZeroAddress } from "ethers";
import {
  type HowlFeeRequest,
  type HowlPaymentSource,
  howlCheckpointAction,
  howlPaymentSource,
  howlTreeOutgrew,
  type PairedAction,
  pairedPoolAction,
} from "@hisoka/adaptors";
import { DARK_POOL_INTERFACE } from "../abi.js";
import { nodeReason } from "../errors.js";
import type { PaidRoute } from "../submit/paid.js";
import { POOL_STATEMENTS, type PoolStatement } from "../submit/poolCall.js";
import type { PoolCall, SubmissionOutcome } from "../submit/ports.js";
import { RACE_ATTEMPTS } from "./config.js";
import { ClientError } from "./errors.js";
import type { FeePayment } from "./rows.js";

/** Where a paid action can stop before anybody but the wallet has seen a proof of it. */
export const UNSEEN_STAGES: ReadonlySet<string> = new Set([
  "precheck",
  "quote",
  "fee-cap",
  "payment",
]);

/** The change leaf among the words of a withdraw. */
const [CHANGE_LEAF] = POOL_STATEMENTS.withdraw.leaves;

/** A Groth16 proof in the encoding the pool's verifiers take. */
const PROOF_BYTES = 512;

interface Pool {
  readonly chainId: bigint;
  readonly pool: string;
}

type Proven = Awaited<
  ReturnType<Parameters<typeof howlPaymentSource>[0]["proveFeeWithdraw"]>
>;

/** What the wallet does for a payment that is on its way. */
export interface PayingWallet {
  readonly route: PaidRoute;
  readonly at: Pool;
  readonly fee: FeePayment;
  /** The fee note as its spend names it. */
  readonly feeNote: { readonly nullifier: bigint; readonly value: bigint };
  /** The leaves the pool action inserts before the fee's change. */
  readonly leaves: number;
  readonly leafCount: () => Promise<bigint>;
  /** Proves the fee an exit asked for. */
  readonly proveFee: (ask: HowlFeeRequest) => Promise<Proven>;
  readonly remember: (fields: Partial<FeePayment>) => Promise<void>;
  readonly log: (line: string) => void;
}

function sourceOf(
  { route, at }: Pick<PayingWallet, "route" | "at">,
  paired: PairedAction,
  leafCount: bigint,
  feeNote: PayingWallet["feeNote"],
  proveFeeWithdraw: PayingWallet["proveFee"],
): HowlPaymentSource {
  return howlPaymentSource({
    ...at,
    adapter: route.adapter,
    feeAsset: route.feeToken,
    feeNoteNullifier: toBeHex(feeNote.nullifier, 32),
    feeNoteValue: feeNote.value,
    paired,
    leafCount,
    proveFeeWithdraw,
  });
}

/** What an exit asks now to land a payment or a cash out of any size. The gas it is asked for tells the two apart; of the
 *  action itself there is nothing to learn, since every word the price is worked out from is zero. */
export async function askFee(
  route: PaidRoute,
  at: Pool,
  statement: Extract<PoolStatement, "transfer" | "withdraw">,
  leafCount: bigint,
): Promise<bigint> {
  const { entrypoint, length } = POOL_STATEMENTS[statement];
  const empty = pairedPoolAction(
    at.pool,
    DARK_POOL_INTERFACE.encodeFunctionData(entrypoint, [
      new Uint8Array(PROOF_BYTES),
      Array.from({ length }, () => toBeHex(0, 32)),
      { submitter: ZeroAddress, expiry: 0n, record: [0n, 0n] },
      ...(statement === "withdraw" ? [toBeHex(0, 32)] : []),
    ]),
  );
  let asked: bigint | null = null;
  const most = (1n << 128n) - 1n;
  const payment: HowlPaymentSource = {
    ...sourceOf(
      { route, at },
      empty,
      leafCount,
      { nullifier: 1n, value: most },
      () => Promise.reject(new Error("only the price was asked for")),
    ),
    buildPaymentData: ({ amount }) => {
      asked = amount;
      return Promise.reject(new Error("only the price was asked for"));
    },
  };
  const result = await route.exits.execute({
    action: howlCheckpointAction(getAddress(at.pool), leafCount),
    payment,
    maxFee: most,
    salt: globalThis.crypto.getRandomValues(new Uint8Array(32)),
  });
  if (asked !== null) return asked;
  throw new ClientError(
    "CHAIN_STATE",
    `no exit named its fee (${"detail" in result ? result.detail : result.status}); try again, or send without a fee`,
    { status: result.status },
  );
}

/** What a paid action is remembered by, before the first exit is asked. */
export const newFeePayment = (leaf: bigint, maxFee: bigint): FeePayment => {
  const random = () =>
    hexlify(globalThis.crypto.getRandomValues(new Uint8Array(32)));
  return {
    leaf,
    maxFee,
    salt: random(),
    paymentId: random(),
    quotes: [],
    pending: null,
  };
};

/**
 * Has an exit land `call`, a proven pool action bound to the payment adapter, for a fee from another note. The tree
 * allowance in the gas limit, and so the fee, is the one of the pool's size at the quote; when the tree outgrew it
 * before the payment landed, the payment took nothing and a new quote is asked for. Every try carries the same payment
 * id, salt and fee note, so no two of them can both settle.
 */
export async function payExit(
  wallet: PayingWallet,
  call: PoolCall,
): Promise<SubmissionOutcome> {
  const { route, at, fee, feeNote, remember } = wallet;
  let quotes = fee.quotes;
  let pending = fee.pending;
  const maxFee = fee.maxFee < feeNote.value ? fee.maxFee : feeNote.value;
  for (let attempt = 1; ; attempt++) {
    let quoted: bigint;
    let payment: HowlPaymentSource;
    try {
      quoted = await wallet.leafCount();
      payment = {
        ...sourceOf(
          wallet,
          pairedPoolAction(at.pool, call.data),
          quoted,
          feeNote,
          async (ask) => {
            const proven = await wallet.proveFee(ask);
            // On record before the exit can land it, so a later session still knows what was paid.
            quotes = [
              ...quotes,
              {
                fee: ask.amount,
                change: BigInt(proven.publicInputs[CHANGE_LEAF]),
              },
            ];
            await remember({ quotes });
            return proven;
          },
        ),
        paymentId: getBytes(fee.paymentId),
      };
    } catch (cause) {
      return {
        status: "not-sent",
        stage: "payment",
        detail: nodeReason(cause),
      };
    }
    const result = await route.exits.execute({
      action: howlCheckpointAction(getAddress(at.pool), quoted),
      payment,
      maxFee,
      salt: getBytes(fee.salt),
      ...(pending === null ? {} : { pending }),
    });
    switch (result.status) {
      case "settled":
        return {
          status: "included",
          txHash: result.txHash,
          blockNumber: result.blockNumber,
        };
      case "unknown":
        if (result.pending !== null)
          await remember({ pending: result.pending });
        return {
          status: "unknown",
          detail: result.detail,
          resumeToken: null,
        };
      case "not-paid": {
        const seen = !UNSEEN_STAGES.has(result.stage);
        if (pending !== null) await remember({ pending: null });
        pending = null;
        const now = seen
          ? await wallet.leafCount().catch(() => quoted)
          : quoted;
        if (
          attempt < RACE_ATTEMPTS &&
          howlTreeOutgrew(quoted, now + BigInt(wallet.leaves) + 1n)
        ) {
          wallet.log(
            `  the pool grew from ${quoted} to ${now} leaves, past what the exit's price covers, and nothing was paid; asking again (attempt ${attempt + 1} of ${RACE_ATTEMPTS})`,
          );
          continue;
        }
        return {
          status: "not-sent",
          stage: result.stage,
          detail: result.detail,
        };
      }
    }
  }
}
