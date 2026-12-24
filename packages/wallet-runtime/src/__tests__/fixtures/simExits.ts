import {
  Contract,
  type ContractRunner,
  hexlify,
  getBytes,
  toBeHex,
  Wallet,
} from "ethers";
import {
  decodeHowlPayment,
  howlCheckpointAction,
  howlPaymentSource,
} from "@hisoka/adaptors";
import { ComplianceKeyRing } from "@hisoka/wallets/state";
import { SeedRoot } from "@hisoka/wallets/keys";
import { assembleFeeWithdraw, ownedNullifier } from "@hisoka/wallets/tx";
import { DARK_POOL_INTERFACE } from "../../abi.js";
import type { PaidExits, PaidOrder, PaidResult } from "../../submit/paid.js";
import {
  SIM_CHAIN_ID,
  SIM_POOL,
  SIM_TOKEN,
  type SimChain,
  simProver,
} from "./simPool.js";
import { openSimCalls } from "./simWallet.js";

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

/** Somebody else with a note of 500 on `chain`. The function returned takes a payment they saw and lands its call
 *  for a fee from their own note, over `exits`. */
export async function strangerOn(
  chain: SimChain,
  exits: PaidExits,
): Promise<(payment: string | undefined) => Promise<PaidResult>> {
  const phrase = Wallet.createRandom().mnemonic?.phrase ?? "";
  const { wallet, reads } = await openSimCalls(chain, { phrase });
  await wallet.shield("hUSD", 500n);
  const spending = await (
    await SeedRoot.fromMnemonic(phrase)
  ).account(0n, null);
  return async (payment) => {
    const state = await wallet.client.sync();
    const [input] = state.restored.notes;
    const { root, leafCount } = state.saved;
    const pool = new Contract(
      SIM_POOL,
      DARK_POOL_INTERFACE,
      reads as unknown as ContractRunner,
    );
    const [rootTime] = (await pool.getFunction("rootStamp")(
      toBeHex(root, 32),
    )) as [bigint];
    const path = await state.tree.getMerklePathAt(
      Number(input.leafIndex),
      leafCount,
    );
    const ring = ComplianceKeyRing.from(state.history.complianceKeys);
    const at = { chainId: SIM_CHAIN_ID, pool: SIM_POOL };
    const nullifier = await ownedNullifier(
      spending.fullViewingKey,
      at,
      input,
      ring.byX(input.note.cMintX),
    );
    return exits.execute({
      action: howlCheckpointAction(SIM_POOL, BigInt(chain.leafCount)),
      maxFee: input.note.value,
      salt: globalThis.crypto.getRandomValues(new Uint8Array(32)),
      payment: howlPaymentSource({
        ...at,
        adapter: ADAPTER,
        feeAsset: SIM_TOKEN,
        feeNoteNullifier: toBeHex(nullifier, 32),
        feeNoteValue: input.note.value,
        paired: decodeHowlPayment(payment ?? "0x").paired,
        proveFeeWithdraw: async (ask) => {
          const a = await assembleFeeWithdraw({
            spending,
            at: { ...at, submitter: ADAPTER, expiry: chain.time + 1_000n },
            view: {
              root,
              rootTime,
              keystore: {
                root: state.keystoreTree.root(),
                currentAt: chain.time,
              },
              hookRoot: 0n,
              compliance: ring.current().key,
              ring,
              path: () => path.map((f) => f.toBigInt()),
            },
            keystore: {
              account: () => {
                throw new Error("the note is no account's");
              },
            },
            input,
            value: ask.amount,
            adapter: ask.adapter,
            paired: ask.paired,
          });
          const proof = await simProver.withdraw(a.witness);
          const [first, second] = a.context.record;
          return {
            proof: hexlify(proof.proof),
            publicInputs: proof.publicInputs,
            context: {
              submitter: a.context.submitter,
              expiry: a.context.expiry,
              record: [first, second],
            },
          };
        },
      }),
    });
  };
}
