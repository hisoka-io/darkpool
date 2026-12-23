import { FeeData, JsonRpcProvider, JsonRpcSigner } from "ethers";
import { expect, it, vi } from "vitest";
import { withFees } from "../fees.js";

const ACCOUNT = `0x${"a1".repeat(20)}`;
const TX = { to: `0x${"b0".repeat(20)}`, data: "0x", gasLimit: 9n };
const paid = {
  ...TX,
  maxFeePerGas: 26_000_000n,
  maxPriorityFeePerGas: 10_000_000n,
};
const node = {
  getFeeData: async () => new FeeData(1n, 26_000_000n, 10_000_000n),
} as JsonRpcProvider;

it("puts the page's fee on what a browser wallet sends, and leaves the rest of it alone", async () => {
  const provider = new JsonRpcProvider("http://127.0.0.1:1");
  const wallet = new JsonRpcSigner(provider, ACCOUNT);
  const checked = vi
    .spyOn(wallet, "sendTransaction")
    .mockResolvedValue({ hash: "0x1" } as never);
  const unchecked = vi
    .spyOn(wallet, "sendUncheckedTransaction")
    .mockResolvedValue("0x2");
  const signer = withFees(wallet, node);
  expect((await signer.sendTransaction(TX)).hash).toBe("0x1");
  expect(await signer.sendUncheckedTransaction(TX)).toBe("0x2");
  expect(checked).toHaveBeenCalledWith(paid);
  expect(unchecked).toHaveBeenCalledWith(paid);
  expect(await signer.getAddress()).toMatch(/^0xa1/i);
  expect(signer.provider).toBe(provider);
  provider.destroy();
});

it("a signer without the unchecked door does not gain one", () => {
  const signer = withFees({ sendTransaction: async (tx: object) => tx }, node);
  expect(
    (signer as { sendUncheckedTransaction?: unknown }).sendUncheckedTransaction,
  ).toBeUndefined();
});
