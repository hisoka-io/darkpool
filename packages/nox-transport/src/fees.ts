import type { JsonRpcProvider } from "ethers";

type Send<Tx, Sent> = (tx: Tx) => Promise<Sent>;

/** What `withFees` needs of a signer: an ethers browser-wallet signer has all of it. */
interface PayingSigner<Tx, Sent> {
  sendTransaction: Send<Tx, Sent>;
  sendUncheckedTransaction?: Send<Tx, string>;
}

/**
 * The same signer, with the page's own fee on each transaction. A browser wallet left to itself asks for a tip that a
 * visitor's test money cannot pay; it uses the page's when there is one, and its owner still sees and can change it.
 * `node` is the transport's `account`.
 */
export function withFees<
  Tx extends object,
  Sent,
  Signer extends PayingSigner<Tx, Sent>,
>(signer: Signer & PayingSigner<Tx, Sent>, node: JsonRpcProvider): Signer {
  const priced = async (tx: Tx): Promise<Tx> => {
    const { maxFeePerGas, maxPriorityFeePerGas } = await node.getFeeData();
    return maxFeePerGas === null
      ? tx
      : { ...tx, maxFeePerGas, maxPriorityFeePerGas };
  };
  return new Proxy(signer, {
    get(target, key) {
      if (key === "sendTransaction")
        return async (tx: Tx) => target.sendTransaction(await priced(tx));
      if (key === "sendUncheckedTransaction" && target[key] !== undefined)
        return async (tx: Tx) => target[key]!(await priced(tx));
      const value: unknown = Reflect.get(target, key, target);
      return typeof value === "function" ? value.bind(target) : value;
    },
  });
}
