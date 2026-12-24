import type { TransactionReceipt, TransactionResponse } from "ethers";
import type { ClientProvider } from "./client.js";

/** A transaction its account sent again under the same nonce: only the later one landed. */
export class Replaced extends Error {
  readonly name = "Replaced";
  constructor(
    readonly receipt: TransactionReceipt,
    /** Whether it does something else than the first one did. */
    readonly cancelled: boolean,
  ) {
    super(`transaction ${receipt.hash} took its place`);
  }
}

/**
 * Looks for what an account sent in place of transaction `txHash`, which carried `call`: once the account's count of
 * landed transactions is past that one's nonce, the block that holds the nonce names the one that landed. A node that
 * dropped the first one before it could be asked knows no nonce; the same call from the account then counts. Each run
 * looks once, and only at blocks not seen before.
 */
export function replacementOf(
  { node, from }: { readonly node: ClientProvider; readonly from: string },
  txHash: string,
  call: {
    readonly to: string;
    readonly data: string;
    /** The account's landed transactions before this one was sent; null when that could not be read. */
    readonly sentBefore: number | null;
  },
): () => Promise<Replaced | null> {
  let first: TransactionResponse | null = null;
  let next: number | null = null;
  const same = (tx: TransactionResponse): boolean =>
    tx.to === call.to && tx.data === call.data && tx.value === 0n;
  return async () => {
    next ??= await node.getBlockNumber();
    first ??= await node.getTransaction(txHash);
    const nonce = first?.nonce ?? call.sentBefore;
    if (nonce === null) return null;
    if ((await node.getTransactionCount(from, "latest")) <= nonce) return null;
    const head = await node.getBlockNumber();
    for (; next <= head; next++) {
      const block = await node.getBlock(next, true);
      const landed = block?.prefetchedTransactions.find(
        (tx) =>
          tx.from === from && (first === null ? same(tx) : tx.nonce === nonce),
      );
      if (landed === undefined || landed.hash === txHash) continue;
      const receipt = await node.getTransactionReceipt(landed.hash);
      return receipt === null ? null : new Replaced(receipt, !same(landed));
    }
    return null;
  };
}
