import { ethers } from "hardhat";
import type { ContractTransactionResponse, TransactionReceipt } from "ethers";

/** Mines `send` and returns its receipt whether or not it reverted, so a failed transaction's gas can be read. */
export async function minedReceipt(
  send: () => Promise<ContractTransactionResponse>,
): Promise<TransactionReceipt> {
  let hash: string | undefined;
  try {
    hash = (await send()).hash;
  } catch {
    const block = await ethers.provider.getBlock("latest");
    hash = block?.transactions[0];
  }
  if (!hash) throw new Error("no transaction was mined for the measurement");
  const receipt = await ethers.provider.getTransactionReceipt(hash);
  if (!receipt) throw new Error(`no receipt for transaction ${hash}`);
  return receipt;
}
