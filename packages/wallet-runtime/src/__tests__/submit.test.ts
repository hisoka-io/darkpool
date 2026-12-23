import { describe, expect, it } from "vitest";
import { checkpointGasHeadroom } from "@hisoka/adaptors";
import { NEW_STORAGE_GAS } from "../submit/direct.js";
import { DARK_POOL_INTERFACE } from "../abi.js";
import { DirectSubmitter, type ReceiptClock } from "../submit/direct.js";
import type { PoolCall, SubmissionContext } from "../submit/ports.js";
import { scriptedRpc, type Handler } from "./fixtures/rpc.js";

const POOL = "0x6dab000000000000000000000000000000000001";
const CALL = { to: POOL, data: "0x12345678" };
const CONTEXT: SubmissionContext = {
  planId: "p",
  nullifiers: [],
  commitments: [],
};
const TX = `0x${"ab".repeat(32)}`;
const POLL_INTERVAL_MS = 2_000;
const RECEIPT_TIMEOUT_MS = 60_000;

/** Time that moves only when the submitter sleeps, so the receipt deadline never races the event loop. */
function virtualClock(): ReceiptClock {
  let now = 0;
  return {
    now: () => now,
    sleep: async (ms) => {
      now += ms;
    },
  };
}

const GAS_ESTIMATE = 900_000n;
const POOL_LEAVES = 1_048_577n;
const LEAF_COUNT_SELECTOR =
  DARK_POOL_INTERFACE.getFunction("getNextLeafIndex")!.selector;

/** Answers the pool's leaf count read and the gas estimate; every other eth_call goes to the test's handler. */
function direct(
  handlers: Readonly<Record<string, Handler>>,
  send: (call: PoolCall) => Promise<string> = async () => TX,
) {
  const simulate = handlers["eth_call"];
  const { rpc, calls } = scriptedRpc({
    eth_estimateGas: () => `0x${GAS_ESTIMATE.toString(16)}`,
    ...handlers,
    eth_call: (params) => {
      const data = (params[0] as { readonly data: string }).data;
      if (data === LEAF_COUNT_SELECTOR) {
        return DARK_POOL_INTERFACE.encodeFunctionResult("getNextLeafIndex", [
          POOL_LEAVES,
        ]);
      }
      if (simulate === undefined) throw new Error("eth_call not scripted");
      return simulate(params);
    },
  });
  return {
    submitter: new DirectSubmitter({
      rpc,
      from: "0x00000000000000000000000000000000000000f0",
      sendTransaction: send,
      sender: "wallet",
      pollIntervalMs: POLL_INTERVAL_MS,
      receiptTimeoutMs: RECEIPT_TIMEOUT_MS,
      clock: virtualClock(),
    }),
    calls,
  };
}

/** Errors a full tree, the outflow limits and the exit queue refuse with: selector and argument words of the compiled
 *  DarkPool ABI. */
const POOL_REFUSALS = [
  ["TreeReservedForExits", "0xbc9ed2fc", 0],
  ["DailyOutflowLimitReached", "0xe5e2776c", 3],
  ["InstantOutflowSpent", "0x94cc0bbb", 3],
  ["ExitQueueUnset", "0xcfd78450", 0],
  ["SecondProofRequired", "0xb8f12432", 1],
  ["SecondProofSuspended", "0xfd3aff5b", 1],
] as const;

describe("direct submitter", () => {
  it("sends the estimate plus the checkpoint headroom at the pool's leaf count as the gas limit", async () => {
    const sent: PoolCall[] = [];
    const { submitter, calls } = direct(
      {
        eth_call: () => "0x",
        eth_getTransactionReceipt: () => ({
          status: "0x1",
          blockNumber: "0x2a",
        }),
      },
      async (call) => {
        sent.push(call);
        return TX;
      },
    );
    expect(await submitter.submit(CALL, CONTEXT)).toMatchObject({
      status: "included",
    });
    expect(sent).toHaveLength(1);
    expect(sent[0]!.gas).toBe(
      GAS_ESTIMATE + checkpointGasHeadroom(POOL_LEAVES) + NEW_STORAGE_GAS,
    );
    expect(sent[0]!.gas! - GAS_ESTIMATE).toBe(
      51_000n + 23_300n * 20n + 250_000n,
    );
    const estimate = calls.find((c) => c.method === "eth_estimateGas");
    expect(estimate?.params[0]).toMatchObject({ to: POOL, data: CALL.data });
  });

  it("does not send when the gas estimate fails", async () => {
    let sent = 0;
    const { submitter } = direct(
      {
        eth_call: () => "0x",
        eth_estimateGas: () => {
          throw new Error("out of gas");
        },
      },
      async () => {
        sent += 1;
        return TX;
      },
    );
    expect(await submitter.submit(CALL, CONTEXT)).toMatchObject({
      status: "not-sent",
      stage: "gas",
    });
    expect(sent).toBe(0);
  });

  it("simulates first and never sends a call the pool would reject, naming the pool's error", async () => {
    let sent = 0;
    const revert = DARK_POOL_INTERFACE.encodeErrorResult("ComplianceKeyStale", [
      2n,
      5n,
      6n,
    ]);
    const { submitter, calls } = direct(
      {
        eth_call: () => {
          throw Object.assign(new Error("execution reverted"), {
            code: 3,
            data: revert,
          });
        },
      },
      async () => {
        sent += 1;
        return TX;
      },
    );
    const out = await submitter.submit(CALL, CONTEXT);
    expect(out).toMatchObject({
      status: "not-sent",
      stage: "simulation",
      errorName: "ComplianceKeyStale",
    });
    expect(sent).toBe(0);
    expect(calls[0]!.params[1]).toBe("latest");
  });

  it("names each error a full tree or the outflow limits refuse with", async () => {
    const WORD = "00".repeat(32);
    for (const [errorName, selector, words] of POOL_REFUSALS) {
      const { submitter } = direct({
        eth_call: () => {
          throw Object.assign(new Error("execution reverted"), {
            code: 3,
            data: selector + WORD.repeat(words),
          });
        },
      });
      expect(await submitter.submit(CALL, CONTEXT)).toMatchObject({
        status: "not-sent",
        errorName,
      });
    }
  });

  it("finds the revert payload nested where client libraries put it", async () => {
    const revert = DARK_POOL_INTERFACE.encodeErrorResult(
      "NullifierAlreadySpent",
      [],
    );
    const { submitter } = direct({
      eth_call: () => {
        throw { error: { code: 3, data: { data: revert } } };
      },
    });
    expect(await submitter.submit(CALL, CONTEXT)).toMatchObject({
      errorName: "NullifierAlreadySpent",
    });
  });

  it("reports included and reverted receipts with their block, and unknown after the receipt timeout", async () => {
    const receipts = [null, { status: "0x1", blockNumber: "0x2a" }];
    const ok = direct({
      eth_call: () => "0x",
      eth_getTransactionReceipt: () => receipts.shift() ?? null,
    });
    expect(await ok.submitter.submit(CALL, CONTEXT)).toEqual({
      status: "included",
      txHash: TX,
      blockNumber: 42,
    });
    const reverted = direct({
      eth_call: () => "0x",
      eth_getTransactionReceipt: () => ({ status: "0x0", blockNumber: "0x2b" }),
    });
    expect(await reverted.submitter.submit(CALL, CONTEXT)).toMatchObject({
      status: "reverted",
      blockNumber: 43,
    });
    const slow = direct({
      eth_call: () => "0x",
      eth_getTransactionReceipt: () => null,
    });
    expect(await slow.submitter.submit(CALL, CONTEXT)).toMatchObject({
      status: "unknown",
      resumeToken: TX,
    });
    expect(
      slow.calls.filter((c) => c.method === "eth_getTransactionReceipt"),
    ).toHaveLength(RECEIPT_TIMEOUT_MS / POLL_INTERVAL_MS);
    const refused = direct({ eth_call: () => "0x" }, async () => {
      throw Object.assign(new Error("user rejected"), { code: 4001 });
    });
    expect(await refused.submitter.submit(CALL, CONTEXT)).toMatchObject({
      status: "not-sent",
      stage: "send",
      detail: "user rejected",
    });
  });

  it("reports unknown, never not-sent, when the signer fails after the transaction may have left", async () => {
    const lost = direct({ eth_call: () => "0x" }, async () => {
      throw new Error("request timed out after eth_sendRawTransaction");
    });
    expect(await lost.submitter.submit(CALL, CONTEXT)).toMatchObject({
      status: "unknown",
      resumeToken: null,
    });
    const wrapped = direct({ eth_call: () => "0x" }, async () => {
      throw Object.assign(new Error("ethers: user rejected action"), {
        code: "ACTION_REJECTED",
      });
    });
    expect(await wrapped.submitter.submit(CALL, CONTEXT)).toMatchObject({
      status: "not-sent",
      stage: "send",
    });
  });

  it("leaves room for a saved root at what Sepolia charged for one", () => {
    // `checkpoint()` on the live pool: leaves, gas used; 21,000 of it is the transaction's own.
    for (const [leaves, used] of [
      [4n, 164_423n],
      [6n, 190_334n],
      [7n, 213_339n],
      [13n, 213_417n],
      [15n, 236_386n],
    ] as const) {
      const cost = used - 21_000n;
      expect(checkpointGasHeadroom(leaves)).toBeLessThan(cost);
      expect(checkpointGasHeadroom(leaves) + NEW_STORAGE_GAS).toBeGreaterThan(
        cost + 100_000n,
      );
    }
  });
});
