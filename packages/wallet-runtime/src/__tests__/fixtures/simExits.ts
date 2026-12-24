import { hexlify, getBytes, toBeHex, Wallet } from "ethers";
import { decodeHowlPayment } from "@hisoka/adaptors";
import type { PaidExits, PaidOrder, PaidResult } from "../../submit/paid.js";
import { SIM_TOKEN, type SimChain } from "./simPool.js";

export const ADAPTER = "0x00000000000000000000000000000000000000ad";
export const EXIT = Wallet.createRandom().address;
/** What the exits of the simulated pool ask unless told otherwise. */
export const FEE = 7n;

/** What an exit does with an order; `settle` lands it, or says that the pool refuses it. */
export type Turn = (settle: () => Promise<PaidResult>) => Promise<PaidResult>;

/** Exits on `chain` that ask `fee`; each order takes the next of `turns`, and is
 *  settled after them. */
export function exitsOn(chain: SimChain, turns: Turn[] = [], fee = FEE) {
  const orders: PaidOrder[] = [];
  const payments: string[] = [];
  let executions = 0n;
  const exits: PaidExits = {
    execute: async (order) => {
      orders.push(order);
      if (fee > order.maxFee)
        return {
          status: "not-paid",
          stage: "fee-cap",
          detail: `quoted fee ${fee}`,
        };
      const executionId = toBeHex(0xe0_000n + ++executions, 32);
      let data: Uint8Array;
      try {
        data = await order.payment.buildPaymentData({
          executionId: getBytes(executionId),
          amount: fee,
          feeAsset: SIM_TOKEN,
        });
      } catch (cause) {
        return {
          status: "not-paid",
          stage: "payment",
          detail: cause instanceof Error ? cause.message : String(cause),
        };
      }
      const payment = hexlify(data);
      payments.push(payment);
      const settle = async (): Promise<PaidResult> => {
        const txHash = await chain.submitPaid(
          EXIT,
          ADAPTER,
          decodeHowlPayment(payment),
          executionId,
        );
        return txHash === null
          ? {
              status: "not-paid",
              stage: "preflight",
              detail: "SIMULATION_FAILED: PaymentFailed",
            }
          : { status: "settled", txHash, blockNumber: chain.head };
      };
      return (turns.shift() ?? ((land) => land()))(settle);
    },
  };
  return {
    orders,
    payments,
    route: { exits, adapter: ADAPTER, feeToken: SIM_TOKEN },
  };
}
