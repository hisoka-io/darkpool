// A local fork of Sepolia with a funded relayer on it, for the check scripts beside this file.
import { type ChildProcess, spawn } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { poolConfigFromJson } from "@hisoka/wallet-runtime/client";
import { JsonRpcProvider, parseEther, toBeHex } from "ethers";

export const config = poolConfigFromJson(
  readFileSync(process.argv[2]!, "utf8"),
);
export const HUSD = "0x3EDc4CdE13C5A1784E7e2b427094C473210356c8";
const FAUCET = "0x07Fbc21f4297A498885d021CE0dCDCe5f5ce02bc";
const forkPort = Number(process.env.FORK_PORT ?? "18910");
const relayerPort = Number(process.env.RELAYER_PORT ?? "18911");
export const rpcUrl = `http://127.0.0.1:${forkPort}`;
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
