// A throwaway key behind the EIP-1193 surface MetaMask gives a page. `window.ethereum.trial` plays the person at the wallet.
import { JsonRpcProvider, Wallet } from "ethers";

const refuse = (code, message) => Object.assign(new Error(message), { code });

export function installMetaMask({ rpc, keys }) {
  const node = new JsonRpcProvider(rpc, 11155111, { staticNetwork: true });
  const wallets = keys.map((key) => new Wallet(key, node));
  const heard = new Map();
  const trial = {
    chain: "0xaa36a7",
    active: 0,
    connected: false,
    decline: 0,
    waitMs: 0,
    asked: [],
    sent: [],
    windows: 0,
  };
  const tell = (name, value) =>
    (heard.get(name) ?? []).forEach((fn) => fn(value));
  const active = () => wallets[trial.active];
  trial.switchAccount = (index) => {
    trial.active = index;
    tell("accountsChanged", [active().address.toLowerCase()]);
  };
  trial.disconnect = () => {
    trial.connected = false;
    tell("accountsChanged", []);
  };
  trial.switchChain = (chain) => {
    trial.chain = chain;
    tell("chainChanged", chain);
  };
  const request = async ({ method, params = [] }) => {
    trial.asked.push(method);
    if (method === "eth_chainId") return trial.chain;
    if (method === "net_version") return String(BigInt(trial.chain));
    if (method === "eth_accounts")
      return trial.connected ? [active().address.toLowerCase()] : [];
    if (method === "eth_requestAccounts") {
      if (trial.decline > 0) {
        trial.decline -= 1;
        throw refuse(4001, "User rejected the request.");
      }
      trial.connected = true;
      return [active().address.toLowerCase()];
    }
    if (method === "wallet_switchEthereumChain") {
      if (trial.decline > 0) {
        trial.decline -= 1;
        throw refuse(4001, "User rejected the request.");
      }
      trial.switchChain(params[0].chainId);
      return null;
    }
    if (method === "eth_sendTransaction") {
      trial.windows += 1;
      const [ask] = params;
      if (trial.waitMs) await new Promise((ok) => setTimeout(ok, trial.waitMs));
      if (trial.decline > 0) {
        trial.decline -= 1;
        throw refuse(
          4001,
          "MetaMask Tx Signature: User denied transaction signature.",
        );
      }
      if (
        ask.chainId !== undefined &&
        BigInt(ask.chainId) !== BigInt(trial.chain)
      )
        throw refuse(
          -32602,
          `Invalid parameters: chainId ${ask.chainId} does not match the selected network ${trial.chain}`,
        );
      const signer = wallets.find(
        ({ address }) => address.toLowerCase() === ask.from.toLowerCase(),
      );
      if (!trial.connected || signer !== active())
        throw refuse(
          4100,
          "The requested account and/or method has not been authorized by the user.",
        );
      const { hash } = await signer.sendTransaction({
        to: ask.to,
        data: ask.data,
        value: ask.value ?? 0n,
        ...(ask.gas || ask.gasLimit
          ? { gasLimit: ask.gas ?? ask.gasLimit }
          : {}),
      });
      trial.sent.push(hash);
      return hash;
    }
    return node.send(method, params);
  };
  window.ethereum = {
    isMetaMask: true,
    request,
    on: (name, fn) => void heard.set(name, [...(heard.get(name) ?? []), fn]),
    removeListener: (name, fn) =>
      void heard.set(
        name,
        (heard.get(name) ?? []).filter((kept) => kept !== fn),
      ),
    trial,
  };
}
