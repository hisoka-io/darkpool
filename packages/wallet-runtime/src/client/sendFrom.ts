import type { AccountSigner } from "./client.js";

/** Sends `tx` from `signer` and gives its hash as soon as the account has it. An ethers browser account otherwise waits
 *  until its node shows the transaction, without end when the account has moved to another network. */
export async function sendFrom(
  signer: AccountSigner,
  tx: Parameters<AccountSigner["sendTransaction"]>[0],
): Promise<string> {
  return signer.sendUncheckedTransaction === undefined
    ? (await signer.sendTransaction(tx)).hash
    : signer.sendUncheckedTransaction(tx);
}
