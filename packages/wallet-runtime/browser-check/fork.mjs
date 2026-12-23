// A local fork of Sepolia: anvil mines a block a second over the chain's real state, so the deployed contracts check the
// page's proofs and every transaction stays on this machine. The node that serves the state keeps about 128 blocks of
// it, so a fork is good for some 25 minutes; start a new one for each run.
import { spawn } from "node:child_process";
import { createServer } from "node:net";
import { setTimeout as sleep } from "node:timers/promises";
import { Interface, toQuantity } from "ethers";

export const SEPOLIA = 11155111n;
export const SEPOLIA_RPC = "https://ethereum-sepolia-rpc.publicnode.com";
const START_TIMEOUT_MS = 60_000;
const RECEIPT_TIMEOUT_MS = 30_000;
const GAS_MONEY = 10n ** 18n;
export const TOKEN = new Interface([
  "function owner() view returns (address)",
  "function balanceOf(address account) view returns (uint256)",
  "function mint(address to, uint256 amount)",
]);

export async function rpc(url, method, params = []) {
  const res = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
  });
  const { result, error } = await res.json();
  if (error) throw new Error(`${method}: ${error.message}`);
  return result;
}

export async function read(url, to, name, args = []) {
  const data = TOKEN.encodeFunctionData(name, args);
  const out = await rpc(url, "eth_call", [{ to, data }, "latest"]);
  return TOKEN.decodeFunctionResult(name, out)[0];
}

/** Whether `url` is an anvil on this machine: a loopback host that answers anvil's own method. */
export async function isLocalFork(url) {
  if (!["127.0.0.1", "localhost", "[::1]"].includes(new URL(url).hostname))
    return false;
  return rpc(url, "anvil_nodeInfo").then(
    (info) => typeof info?.currentBlockNumber === "string",
    () => false,
  );
}

/** Refuses a taken port, so the caller never talks to a node this script did not start. */
const claimPort = (port) =>
  new Promise((ok, no) => {
    const probe = createServer().once("error", no);
    probe.listen(port, "127.0.0.1", () => probe.close(ok));
  });

export async function startFork({ port, forkUrl = SEPOLIA_RPC }) {
  await claimPort(port);
  // No dev accounts: on Sepolia theirs carry code that forwards whatever they receive.
  const anvil = spawn(
    "anvil",
    [
      ...["--fork-url", forkUrl, "--chain-id", String(SEPOLIA)],
      ...["--port", String(port), "--block-time", "1", "--accounts", "0"],
      ...["--no-storage-caching", "--silent"],
    ],
    { stdio: ["ignore", "ignore", "inherit"] },
  );
  const kill = () => anvil.kill();
  const quit = () => process.exit(130);
  process.once("exit", kill);
  process.once("SIGINT", quit).once("SIGTERM", quit);
  const gone = new Promise((ok) => {
    anvil.once("exit", (code) => ok(`anvil exited with code ${code}`));
    anvil.once("error", (err) => ok(`anvil did not start: ${err.message}`));
  });
  const stop = async () => {
    process.off("exit", kill).off("SIGINT", quit).off("SIGTERM", quit);
    kill();
    await gone;
  };

  const url = `http://127.0.0.1:${port}`;
  try {
    const deadline = Date.now() + START_TIMEOUT_MS;
    while (!(await isLocalFork(url))) {
      const ended = await Promise.race([gone, sleep(200)]);
      if (ended !== undefined) throw new Error(ended);
      if (Date.now() > deadline)
        throw new Error(`no fork after ${START_TIMEOUT_MS} ms`);
    }
    const [latest, finalized] = await Promise.all(
      ["latest", "finalized"].map((tag) =>
        rpc(url, "eth_getBlockByNumber", [tag, false]),
      ),
    );
    if (finalized === null)
      throw new Error("the fork serves no finalized block");
    return {
      url,
      stop,
      latest: Number(latest.number),
      finalized: Number(finalized.number),
    };
  } catch (err) {
    await stop();
    throw err;
  }
}

/** Gives `address` one ETH of gas money and `amount` of `token` on a local fork, the tokens minted by the token's owner. */
export async function fund(url, address, token, amount) {
  if (!(await isLocalFork(url)))
    throw new Error("only an account on a local fork can be funded this way");
  const owner = await read(url, token, "owner");
  for (const account of [address, owner])
    await rpc(url, "anvil_setBalance", [account, toQuantity(GAS_MONEY)]);
  await rpc(url, "anvil_impersonateAccount", [owner]);
  const hash = await rpc(url, "eth_sendTransaction", [
    {
      from: owner,
      to: token,
      data: TOKEN.encodeFunctionData("mint", [address, amount]),
    },
  ]);
  await rpc(url, "anvil_stopImpersonatingAccount", [owner]);
  const deadline = Date.now() + RECEIPT_TIMEOUT_MS;
  for (;;) {
    const receipt = await rpc(url, "eth_getTransactionReceipt", [hash]);
    if (receipt?.status === "0x1") return;
    if (receipt !== null || Date.now() > deadline)
      throw new Error(`the mint ${hash} did not land`);
    await sleep(200);
  }
}
