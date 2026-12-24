import type { PaidOrder } from "@hisoka/wallet-runtime/client";
import { describe, expect, it } from "vitest";
import { meshExits, type MeshOptions, type MeshResult } from "../paid.js";

const HASH = `0x${"ab".repeat(32)}`;
const ENTRY_POINT = "0x00000000000000000000000000000000000000e1";
const order: PaidOrder = {
  action: { target: ENTRY_POINT, data: new Uint8Array(4), gasLimit: 5n },
  payment: {} as PaidOrder["payment"],
  maxFee: 9n,
  salt: new Uint8Array(32).fill(3),
};

/** What the mesh's answer becomes, and the options it was asked with. */
async function asked(answer: MeshResult, extra: Partial<PaidOrder> = {}) {
  const seen: { client: string; options: MeshOptions<string> }[] = [];
  const result = await meshExits({
    executePaid: (client: string, options: MeshOptions<string>) => {
      seen.push({ client, options });
      return Promise.resolve(answer);
    },
    client: "client",
    chainId: 31_337n,
    entryPoint: ENTRY_POINT,
    preflight: "own node",
  }).execute({ ...order, ...extra });
  return { result, seen };
}

describe("the mesh's paid exits as the wallet's", () => {
  it("get the order whole: the limit, the salt, the wallet's own node, and an earlier try that may still settle", async () => {
    const { seen } = await asked({ status: "dry-run" });
    expect(seen).toEqual([
      {
        client: "client",
        options: {
          chainId: 31_337n,
          entryPoint: ENTRY_POINT,
          action: order.action,
          payment: order.payment,
          maxTotalFee: 9n,
          intentSalt: order.salt,
          preflight: "own node",
        },
      },
    ]);
    const again = await asked(
      { status: "dry-run" },
      { pending: { executionId: HASH, validUntil: 77n } },
    );
    expect(again.seen[0]?.options.pending).toEqual({
      executionId: HASH,
      validUntilUnix: 77n,
    });
  });

  it("settled a payment also when only the call after it failed", async () => {
    for (const status of ["settled", "paid-action-failed"] as const)
      expect(
        (await asked({ status, transactionHash: HASH, blockNumber: 12n }))
          .result,
      ).toEqual({ status: "settled", txHash: HASH, blockNumber: 12 });
  });

  it("say where an unpaid one stopped, and what an open one waits for", async () => {
    expect(
      (
        await asked({
          status: "not-paid",
          stage: "fee-cap",
          code: "FEE_ABOVE_MAXIMUM",
          detail: "quoted fee 12",
        })
      ).result,
    ).toEqual({
      status: "not-paid",
      stage: "fee-cap",
      detail: "FEE_ABOVE_MAXIMUM: quoted fee 12",
    });
    const open = {
      status: "unknown",
      executionId: HASH,
      validUntilUnix: 77n,
      detail: "not settled at block 3",
    } as const;
    expect((await asked(open)).result).toEqual({
      status: "unknown",
      detail: open.detail,
      pending: { executionId: HASH, validUntil: 77n },
    });
    expect((await asked({ ...open, executionId: null })).result).toMatchObject({
      pending: null,
    });
    expect((await asked({ status: "dry-run" })).result.status).toBe("not-paid");
  });
});
