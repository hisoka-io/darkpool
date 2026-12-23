// One visitor's whole path in a browser: test money, a shield from the visitor's own account, then cash outs that the
// relayer lands. Without a relayer it opens the wallet, reads the pool, flips the switch and reads again both ways.
// packages/relayer/scripts/page-check.ts serves this page and checks the result on chain.
// Query: ?mode=nox|direct&rpc=<url>[&spare=<url>][&relayer=<url>]&n=<cash outs>[&trace]
import { NonceManager, Wallet } from "ethers";
import { firstVisit, openWallet } from "./example.js";

const q = new URLSearchParams(location.search);
const need = (name: string): string => {
  const value = q.get(name);
  if (value === null) throw new Error(`missing ?${name}=`);
  return value;
};

async function run() {
  const t0 = performance.now();
  const at = () => Math.round(performance.now() - t0);
  const seen: string[] = [];
  const say = (line: string) => {
    if (seen.at(-1)?.endsWith(line) !== true) seen.push(`${at()} ${line}`);
  };
  const mode = need("mode") as "nox" | "direct";
  const opened = await openWallet(
    {
      mode,
      relayerUrl: q.get("relayer"),
      rpcUrls: [need("rpc"), ...q.getAll("spare")],
    },
    (now) =>
      say(
        "step" in now
          ? `${now.step}${"action" in now ? ` ${now.action}` : ""}${"by" in now ? ` by ${now.by}` : ""}`
          : `network ${now.network}, rpc ${now.rpc[0]}, relayer ${now.relayer}, spend ${now.spend}`,
      ),
  );
  const { wallet, transport } = opened;
  if (q.has("trace"))
    transport().providers.forEach((provider, i) =>
      provider.on("debug", (now: { action: string; payload?: unknown }) => {
        const calls = [now.payload ?? []].flat() as { method: string }[];
        const names = calls.map((c) => c.method.replace("eth_", "")).join("+");
        seen.push(`${at()} rpc ${i} ${names === "" ? "answered" : names}`);
      }),
    );
  const openMs = at();
  const read = async () => {
    const start = at();
    const { block, tokens } = await wallet.balance();
    const [husd] = tokens;
    return { block, held: String(husd!.total), ms: at() - start };
  };
  const reads = [await read()];
  if (transport().relayer === null) {
    for (const next of [mode === "nox" ? "direct" : "nox", mode] as const) {
      if (next === "nox" && !need("rpc").startsWith("https:")) break;
      opened.flip(next);
      reads.push(await read());
    }
    await wallet.close();
    transport().close();
    return { isolated: crossOriginIsolated, openMs, reads, seen };
  }

  const visitor = new NonceManager(
    new Wallet(Wallet.createRandom().privateKey, transport().account),
  );
  const payee = Wallet.createRandom().address;
  const cashOuts: { txHash: string; status: string; ms: number }[] = [];
  let start = at();
  const note = ({ txHash, status }: { txHash: string; status: string }) => {
    cashOuts.push({ txHash, status, ms: at() - start });
    start = at();
  };
  note(await firstVisit(opened, visitor, payee));
  const address = await visitor.getAddress();
  const nonce = await transport().account.getTransactionCount(address);
  while (cashOuts.length < Number(need("n")))
    note(await wallet.cashOut("hUSD", 10_000_000n, payee));
  reads.push(await read());
  await wallet.close();
  transport().close();
  return {
    isolated: crossOriginIsolated,
    visitor: address,
    payee,
    nonce,
    openMs,
    reads,
    cashOuts,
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
