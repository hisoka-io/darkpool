// One visitor's whole path in a browser: test money, a shield from the visitor's own account, then withdraws that the
// relayer lands. Without a relayer it opens the wallet and reads the pool. packages/relayer/scripts/page-check.ts serves
// this page and checks the result on chain.
// Query: ?mode=nox|direct&rpc=<url>[&spare=<url>][&relayer=<url>]&config=<pool config>&token=<address>&n=<withdraws>[&trace]
import {
  BrowserStore,
  HowlClient,
  type LandedAction,
  type PoolConfig,
} from "@hisoka/wallet-runtime/browser";
import { SeedRoot } from "@hisoka/wallets/keys";
import { Wallet } from "ethers";
import { firstVisit, openWallet } from "./example.js";

const q = new URLSearchParams(location.search);
const need = (name: string): string => {
  const value = q.get(name);
  if (value === null) throw new Error(`missing ?${name}=`);
  return value;
};
const units = (n: number) => BigInt(n) * 1_000_000n;

async function run() {
  const t0 = performance.now();
  const at = () => Math.round(performance.now() - t0);
  const seen: string[] = [];
  const raw = JSON.parse(need("config")) as PoolConfig & { chainId: string };
  const visitor = Wallet.createRandom();
  const show = (line: string) => {
    if (seen.at(-1)?.endsWith(line) !== true) seen.push(`${at()} ${line}`);
  };
  const opened = await openWallet(
    {
      mode: need("mode") as "nox" | "direct",
      relayerUrl: q.get("relayer"),
      rpcUrls: [need("rpc"), ...q.getAll("spare")],
    },
    (provider) => new Wallet(visitor.privateKey, provider),
    {
      config: { ...raw, chainId: BigInt(raw.chainId) },
      seed: await SeedRoot.fromMnemonic(Wallet.createRandom().mnemonic!.phrase),
      store: await BrowserStore.open(),
      progress: (now) =>
        show(
          `${now.step}${"action" in now ? ` ${now.action}` : ""}${"by" in now ? ` by ${now.by}` : ""}`,
        ),
    },
    ({ network, rpc, relayer, spend }) =>
      show(
        `network ${network}, rpc ${rpc[0]}, relayer ${relayer}, spend ${spend}`,
      ),
  );
  const { transport, wallet } = opened;
  if (q.has("trace"))
    transport.providers.forEach((provider, i) =>
      provider.on("debug", (now: { action: string; payload?: unknown }) => {
        const calls = [now.payload ?? []].flat() as { method: string }[];
        const names = calls.map((c) => c.method.replace("eth_", "")).join("+");
        seen.push(`${at()} rpc ${i} ${names === "" ? "answered" : names}`);
      }),
    );
  const openMs = at();
  const { block, tree } = await wallet.sync();
  const read = { block, leaves: tree.nextLeafIndex, ms: at() - openMs };
  if (transport.relayer === null) {
    transport.close();
    return { isolated: crossOriginIsolated, openMs, read, seen };
  }

  const payee = Wallet.createRandom().address;
  const withdraws: { txHash: string; block: number; ms: number }[] = [];
  let start = at();
  const note = ({ txHash, blockNumber }: LandedAction) => {
    withdraws.push({ txHash, block: blockNumber, ms: at() - start });
    start = at();
  };
  note(await firstVisit(opened, need("token"), payee));
  const nonce = await transport.account.getTransactionCount(visitor.address);
  while (withdraws.length < Number(need("n"))) {
    const [unspent] = HowlClient.unspent(await wallet.sync());
    note(await wallet.withdraw(unspent!.leafIndex, units(10), payee));
  }
  const left = HowlClient.unspent(await wallet.sync()).map((n) =>
    String(n.note.value),
  );
  transport.close();
  return {
    isolated: crossOriginIsolated,
    read,
    visitor: visitor.address,
    payee,
    nonce,
    openMs,
    withdraws,
    left,
    seen,
  };
}

declare global {
  interface Window {
    walletResult: Promise<unknown>;
  }
}
window.walletResult = run().catch((e: unknown) => ({
  error: e instanceof Error ? `${e.message}\n${e.stack ?? ""}` : String(e),
}));
