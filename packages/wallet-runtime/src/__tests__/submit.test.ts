import { describe, expect, it } from "vitest";
import { Fr } from "@aztec/foundation/fields";
import { checkpointGasHeadroom } from "@hisoka/adaptors";
import { hexlify } from "ethers";
import { DARK_POOL_INTERFACE } from "../abi.js";
import { DirectSubmitter, type ReceiptClock } from "../submit/direct.js";
import {
  decodeNoxResume,
  encodeNoxResume,
  NoxSubmitter,
  type NoxPaidOptions,
  type NoxPaidResult,
} from "../submit/nox.js";
import type {
  FeeWithdrawProver,
  PoolCall,
  SubmissionContext,
} from "../submit/ports.js";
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
      GAS_ESTIMATE + checkpointGasHeadroom(POOL_LEAVES),
    );
    expect(sent[0]!.gas! - GAS_ESTIMATE).toBe(51_000n + 23_300n * 20n);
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
});

/** An executor shaped like nox-client 0.8.0's `executePaid` binding: options in, result union out. */
function executor(results: NoxPaidResult[]) {
  const seen: NoxPaidOptions[] = [];
  return {
    seen,
    executor: {
      async execute(options: NoxPaidOptions): Promise<NoxPaidResult> {
        seen.push(options);
        const next = results.shift();
        if (next === undefined) throw new Error("no scripted result");
        return next;
      },
    },
  };
}

const ADAPTER = "0x00000000000000000000000000000000000ad0a7";
const FEE_ASSET = "0x00000000000000000000000000000000000a55e7";
const FEE: FeeWithdrawProver = {
  nullifier: new Fr(0x0505n),
  assetId: new Fr(BigInt(FEE_ASSET)),
  value: 500n,
  prove: async () => {
    throw new Error(
      "the fee is proved only when the executor builds payment data",
    );
  },
};
const PAID: SubmissionContext = { ...CONTEXT, fee: FEE };

const ENTRY_POINT = "0x00000000000000000000000000000000000e0001";
const NOX_ESTIMATE = 21_000n;

/** The pool's leaf count read answers `POOL_LEAVES`; the withdraw adapter's MULTISIG() answers false. */
function noxPreflight(
  estimateGas: NoxPaidOptions["preflight"]["estimateGas"] = async () =>
    NOX_ESTIMATE,
): NoxPaidOptions["preflight"] {
  return {
    call: async (tx) =>
      tx.data === LEAF_COUNT_SELECTOR
        ? DARK_POOL_INTERFACE.encodeFunctionResult("getNextLeafIndex", [
            POOL_LEAVES,
          ])
        : `0x${"00".repeat(32)}`,
    estimateGas,
  };
}

function nox(
  results: NoxPaidResult[],
  overrides: {
    readonly actionGasLimit?: bigint;
    readonly preflight?: NoxPaidOptions["preflight"];
  } = {},
) {
  const ex = executor(results);
  return {
    ...ex,
    submitter: new NoxSubmitter({
      executor: ex.executor,
      chainId: 31337n,
      entryPoint: ENTRY_POINT,
      paymentAdapter: ADAPTER,
      maxTotalFee: 1_000n,
      intentSalt: new Uint8Array(32).fill(9),
      preflight: overrides.preflight ?? noxPreflight(),
      ...(overrides.actionGasLimit === undefined
        ? {}
        : { actionGasLimit: overrides.actionGasLimit }),
    }),
  };
}

const SETTLED: NoxPaidResult = {
  status: "settled",
  executionId: `0x${"01".repeat(32)}`,
  transactionHash: TX,
  blockNumber: 77n,
};

describe("Nox submitter", () => {
  it("passes the pool call as the paid action with the fee note's payment source", async () => {
    const { submitter, seen } = nox([
      {
        status: "settled",
        executionId: `0x${"01".repeat(32)}`,
        transactionHash: TX,
        blockNumber: 77n,
      },
    ]);
    expect(await submitter.submit(CALL, PAID)).toEqual({
      status: "included",
      txHash: TX,
      blockNumber: 77,
    });
    const options = seen[0]!;
    expect(options.action.target).toBe(POOL);
    expect([...options.action.data]).toEqual([0x12, 0x34, 0x56, 0x78]);
    expect(options.payment.adapter.toLowerCase()).toBe(ADAPTER);
    expect(options.payment.feeAsset.toLowerCase()).toBe(FEE_ASSET);
    // A fresh random id, never the fee note's nullifier (0x0505 here), which exits must not see before it lands.
    expect(options.payment.paymentId).toHaveLength(32);
    expect(BigInt(hexlify(options.payment.paymentId))).not.toBe(0x0505n);
    expect(options.maxTotalFee).toBe(1_000n);
    expect(options.pending).toBeUndefined();
  });

  it("sets the action gas limit to the estimate from the EntryPoint plus the checkpoint headroom at the pool's leaf count", async () => {
    const estimates: { from: string; to: string; data: string }[] = [];
    const { submitter, seen } = nox([SETTLED], {
      preflight: noxPreflight(async (tx) => {
        estimates.push(tx);
        return NOX_ESTIMATE;
      }),
    });
    expect(await submitter.submit(CALL, PAID)).toMatchObject({
      status: "included",
    });
    expect(seen[0]!.action.gasLimit).toBe(
      NOX_ESTIMATE + checkpointGasHeadroom(POOL_LEAVES),
    );
    expect(seen[0]!.action.gasLimit! - NOX_ESTIMATE).toBe(
      51_000n + 23_300n * 20n,
    );
    expect(estimates).toEqual([
      { from: ENTRY_POINT, to: POOL, data: CALL.data },
    ]);
  });

  it("keeps an app-set action gas limit, and pays nothing when the action cannot be estimated", async () => {
    const fixed = nox([SETTLED], { actionGasLimit: 2_000_000n });
    await fixed.submitter.submit(CALL, PAID);
    expect(fixed.seen[0]!.action.gasLimit).toBe(2_000_000n);

    const failing = nox([], {
      preflight: noxPreflight(async () => {
        throw new Error("execution reverted: NullifierAlreadySpent");
      }),
    });
    expect(await failing.submitter.submit(CALL, PAID)).toMatchObject({
      status: "not-sent",
      stage: "gas",
    });
    expect(failing.seen).toEqual([]);
  });

  it("still resumes an unknown execution whose action no longer estimates", async () => {
    const pending = {
      executionId: `0x${"07".repeat(32)}`,
      validUntilUnix: 789n,
    };
    const { submitter, seen } = nox([SETTLED], {
      preflight: noxPreflight(async () => {
        throw new Error("execution reverted: NullifierAlreadySpent");
      }),
    });
    expect(submitter.resume(PAID.planId, encodeNoxResume(pending))).toBe(true);
    expect(await submitter.submit(CALL, PAID)).toMatchObject({
      status: "included",
    });
    expect(seen[0]!.pending).toEqual(pending);
    expect(seen[0]!.action.gasLimit).toBeUndefined();
  });

  it("maps every executePaid outcome, and resumes an unknown one instead of paying twice", async () => {
    const pending = {
      executionId: `0x${"02".repeat(32)}`,
      validUntilUnix: 123n,
    };
    const { submitter, seen } = nox([
      { status: "unknown", ...pending, detail: "exit went silent" },
      {
        status: "paid-action-failed",
        executionId: pending.executionId,
        transactionHash: TX,
        blockNumber: 9n,
        returnPrefixHash: `0x${"03".repeat(32)}`,
      },
      {
        status: "not-paid",
        stage: "quote",
        code: "NO_EXIT",
        detail: "no exit quoted",
      },
      { status: "dry-run", executionId: pending.executionId },
      {
        status: "unknown",
        executionId: null,
        validUntilUnix: null,
        detail: "consumed",
      },
    ]);
    const unknown = await submitter.submit(CALL, PAID);
    expect(unknown).toEqual({
      status: "unknown",
      detail: "exit went silent",
      resumeToken: encodeNoxResume(pending),
    });
    expect(
      unknown.status === "unknown" &&
        submitter.resume(PAID.planId, unknown.resumeToken ?? ""),
    ).toBe(true);
    expect(await submitter.submit(CALL, PAID)).toMatchObject({
      status: "reverted",
      blockNumber: 9,
    });
    expect(seen[1]!.pending).toEqual(pending);
    expect(await submitter.submit(CALL, PAID)).toEqual({
      status: "not-sent",
      stage: "quote",
      detail: "NO_EXIT: no exit quoted",
    });
    expect(seen[2]!.pending).toBeUndefined();
    expect(await submitter.submit(CALL, PAID)).toMatchObject({
      status: "not-sent",
      stage: "dry-run",
    });
    expect(await submitter.submit(CALL, PAID)).toMatchObject({
      status: "unknown",
      resumeToken: null,
    });
  });

  it("resumes an unknown execution only for the plan that sent it", async () => {
    const pending = {
      executionId: `0x${"06".repeat(32)}`,
      validUntilUnix: 456n,
    };
    const other: SubmissionContext = { ...PAID, planId: "other" };
    const { submitter, seen } = nox([
      { status: "unknown", ...pending, detail: "exit went silent" },
      {
        status: "not-paid",
        stage: "quote",
        code: "NO_EXIT",
        detail: "no exit quoted",
      },
      {
        status: "settled",
        executionId: pending.executionId,
        transactionHash: TX,
        blockNumber: 12n,
      },
      {
        status: "not-paid",
        stage: "quote",
        code: "NO_EXIT",
        detail: "no exit quoted",
      },
    ]);
    const unknown = await submitter.submit(CALL, PAID);
    expect(
      unknown.status === "unknown" &&
        submitter.resume(PAID.planId, unknown.resumeToken ?? ""),
    ).toBe(true);
    expect(submitter.resume(other.planId, "not a token")).toBe(false);

    await submitter.submit(CALL, other);
    expect(seen[1]!.pending).toBeUndefined();
    expect(await submitter.submit(CALL, PAID)).toMatchObject({
      status: "included",
    });
    expect(seen[2]!.pending).toEqual(pending);
    await submitter.submit(CALL, PAID);
    expect(seen[3]!.pending).toBeUndefined();
  });

  it("sends nothing for an action that leased no fee note, or whose fee note cannot pay", async () => {
    const { submitter, seen } = nox([]);
    expect(await submitter.submit(CALL, CONTEXT)).toMatchObject({
      status: "not-sent",
      stage: "payment",
    });
    expect(
      await submitter.submit(CALL, { ...CONTEXT, fee: { ...FEE, value: 0n } }),
    ).toMatchObject({ status: "not-sent", stage: "payment" });
    expect(seen).toEqual([]);
  });

  it("reads the adapter kind through the preflight port and refuses the multisig instance before proving", async () => {
    const reads: { to: string; data: string; block: bigint | "latest" }[] = [];
    let proved = false;
    const submitter = new NoxSubmitter({
      executor: {
        async execute(options) {
          await options.payment.buildPaymentData({
            executionId: new Uint8Array(32).fill(1),
            amount: 5n,
            feeAsset: options.payment.feeAsset,
          });
          throw new Error("the payment data must be refused");
        },
      },
      chainId: 31337n,
      entryPoint: "0x00000000000000000000000000000000000e0001",
      paymentAdapter: ADAPTER,
      maxTotalFee: 1_000n,
      intentSalt: new Uint8Array(32).fill(9),
      preflight: {
        call: async (tx, block) => {
          reads.push({ to: tx.to, data: tx.data, block });
          return `0x${"00".repeat(31)}01`;
        },
        estimateGas: async () => 21_000n,
      },
    });
    const fee: FeeWithdrawProver = {
      ...FEE,
      prove: async () => {
        proved = true;
        throw new Error("must not prove");
      },
    };
    await expect(submitter.submit(CALL, { ...CONTEXT, fee })).rejects.toThrow(
      /MULTISIG\(\) is true/,
    );
    expect(proved).toBe(false);
    expect(reads.map((r) => ({ ...r, to: r.to.toLowerCase() }))).toEqual([
      { to: POOL, data: LEAF_COUNT_SELECTOR, block: "latest" },
      { to: ADAPTER, data: "0x2530b145", block: "latest" },
    ]);
  });

  it("round-trips a resume token and refuses a malformed one", () => {
    const pending = { executionId: `0x${"04".repeat(32)}`, validUntilUnix: 5n };
    expect(decodeNoxResume(encodeNoxResume(pending))).toEqual(pending);
    expect(decodeNoxResume("{}")).toBeNull();
    expect(decodeNoxResume("not json")).toBeNull();
    expect(
      decodeNoxResume(
        JSON.stringify({ executionId: "0x12", validUntilUnix: "5" }),
      ),
    ).toBeNull();
  });
});
