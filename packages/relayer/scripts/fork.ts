// A local fork of Sepolia with a funded relayer on it, for the check scripts beside this file. With HOWL_DEPLOYMENT,
// HOWL_LOCAL_RPC and HOWL_LOCAL_TOKENS set, the chain is the caller's own node on this machine instead, with the pool
// of that deployment record on it; the first token named is the test money.
import { type ChildProcess, spawn } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { localPoolFromEnv, networkFor } from "@hisoka/wallet-runtime/client";
import { JsonRpcProvider, parseEther, toBeHex } from "ethers";

const local = localPoolFromEnv(process.env, (file) =>
  readFileSync(file, "utf8"),
);
const network = networkFor(local);
export const { config } = network;
export const HUSD = network.tokens[0]!.address;
const FAUCET = "0x07Fbc21f4297A498885d021CE0dCDCe5f5ce02bc";
const forkPort = Number(process.env.FORK_PORT ?? "18910");
const relayerPort = Number(process.env.RELAYER_PORT ?? "18911");
export const rpcUrl = local?.rpcUrl ?? `http://127.0.0.1:${forkPort}`;
export const relayerUrl = `http://127.0.0.1:${relayerPort}`;
export const stateDir = mkdtempSync(join(tmpdir(), "relayer-check-"));
const children: ChildProcess[] = [];
const started = Date.now();
const failures: string[] = [];
let logged = "";
export const relayerLog = () => logged;

export const say = (line: string) =>
  console.log(`[${((Date.now() - started) / 1000).toFixed(0)}s] ${line}`);
export function check(name: string, ok: boolean, seen?: unknown): void {
  say(`${ok ? "true " : "FALSE"} ${name}${ok ? "" : `: ${String(seen)}`}`);
  if (!ok) failures.push(name);
}
export const wait = (ms: number) =>
  new Promise<void>((ok) => setTimeout(ok, ms));
export async function until<T>(
  what: string,
  read: () => Promise<T | null | undefined | false>,
  ms = 60_000,
): Promise<T> {
  for (const end = Date.now() + ms; Date.now() < end; await wait(500)) {
    const value = await read().catch(() => null);
    if (value) return value;
  }
  throw new Error(`gave up waiting for ${what}`);
}

export function startRelayer(
  overrides: Record<string, string> = {},
): ChildProcess {
  const child = spawn(process.execPath, ["dist/main.js"], {
    env: {
      PATH: process.env.PATH,
      RELAYER_RPC_URLS: rpcUrl,
      RELAYER_CHAIN_ID: config.chainId.toString(),
      RELAYER_POOL: config.pool,
      RELAYER_PORT: String(relayerPort),
      RELAYER_STATE_DIR: stateDir,
      RELAYER_DRIP_TOKEN: HUSD,
      ...overrides,
    },
  });
  child.stdout!.on("data", (d) => (logged += String(d)));
  child.stderr!.on("data", (d) => (logged += String(d)));
  children.push(child);
  return child;
}
export const stop = (child: ChildProcess, signal: NodeJS.Signals = "SIGTERM") =>
  new Promise<void>((ok) => {
    child.once("exit", () => ok());
    child.kill(signal);
  });

export async function startFork(): Promise<JsonRpcProvider> {
  if (local !== null) {
    const node = new JsonRpcProvider(rpcUrl, undefined, {
      staticNetwork: true,
    });
    const served = BigInt((await node.send("eth_chainId", [])) as string);
    if (served !== config.chainId)
      throw new Error(
        `the node at ${rpcUrl} serves chain ${served}, and the deployment record is of chain ${config.chainId}`,
      );
    return node;
  }
  const forkUrl =
    process.env.FORK_RPC ?? "https://ethereum-sepolia-rpc.publicnode.com";
  children.push(
    spawn(
      "anvil",
      [
        "--fork-url",
        forkUrl,
        "--port",
        String(forkPort),
        "--block-time",
        process.env.BLOCK_S ?? "2",
        "--silent",
      ],
      { stdio: "ignore" },
    ),
  );
  await until(
    "the fork",
    async () =>
      (await fetch(rpcUrl, { method: "POST", body: "{}" })).status > 0,
  );
  return new JsonRpcProvider(rpcUrl, undefined, { staticNetwork: true });
}

/** The money the operator sends to the address the server prints. */
export async function fund(
  chain: JsonRpcProvider,
  address: string,
): Promise<void> {
  await chain.send("anvil_setBalance", [address, toBeHex(parseEther("0.06"))]);
  await chain.send("anvil_setBalance", [FAUCET, toBeHex(parseEther("1"))]);
  await chain.send("anvil_impersonateAccount", [FAUCET]);
  const words = [BigInt(address), 10_000_000_000n].map((w) =>
    w.toString(16).padStart(64, "0"),
  );
  const mint = (await chain.send("eth_sendTransaction", [
    { from: FAUCET, to: HUSD, data: `0x40c10f19${words.join("")}` },
  ])) as string;
  await until("the mint", () => chain.getTransactionReceipt(mint));
}

export function run(title: string, main: () => Promise<void>): void {
  main()
    .catch((cause: unknown) => {
      failures.push("the run itself");
      console.error(cause);
    })
    .finally(() => {
      for (const child of children) child.kill("SIGKILL");
      rmSync(stateDir, { recursive: true, force: true });
      if (failures.length > 0)
        console.log(logged.split("\n").slice(-25).join("\n"));
      console.log(
        failures.length === 0
          ? `${title} PASSED`
          : `${title} FAILED: ${failures.join("; ")}`,
      );
      process.exit(failures.length === 0 ? 0 : 1);
    });
}
