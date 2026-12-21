// The relayer against a local fork of Sepolia, end to end. Passes only if the visitor's account sends nothing after the
// shield, the relayer sends each spend, the payee gets the exact amount, a repeat costs nothing, junk is refused with no
// gas spent, a second drip is refused, and each ceiling pauses and passes.
// Usage: tsx scripts/fork-check.ts <deployment record>   env: FORK_RPC, FORK_PORT (18910), RELAYER_PORT (18911)
import { readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { openTransport } from "@hisoka/nox-transport";
import { parseEther, toBeHex, Wallet } from "ethers";
import {
  check,
  config,
  fund,
  HUSD,
  relayerLog,
  relayerUrl,
  rpcUrl,
  run,
  say,
  startFork,
  startRelayer,
  stateDir,
  stop,
  until,
  wait,
} from "./fork.js";
import { noteWorth, openVisitor } from "./visitor.js";

async function main(): Promise<void> {
  const chain = await startFork();
  let service = startRelayer();
  const transport = openTransport({
    mode: "direct",
    relayerUrl,
    rpcUrls: [rpcUrl],
  });
  const relayer = transport.relayer!;
  const { relayer: address } = await until("the relayer", () => relayer.info());
  check(
    "the key file is its owner's alone",
    (statSync(join(stateDir, "key")).mode & 0o777) === 0o600,
  );
  // Callers within a second share one answer.
  const paused = async () => {
    await wait(1_100);
    return (await relayer.info()).paused;
  };
  check(
    "without gas money it says paused",
    (await paused()) !== null,
    await paused(),
  );

  await fund(chain, address);
  check(
    "funded, it is no longer paused",
    (await paused()) === null,
    await paused(),
  );

  const v = await openVisitor(transport, config, HUSD, address, (line) =>
    say(line.trim()),
  );
  const units = (n: number) => BigInt(n) * 1_000_000n;
  const { txHashes } = await relayer.drip(v.wallet.address);
  for (const hash of txHashes)
    await until("the drip", () => chain.getTransactionReceipt(hash));
  check(
    "the drip gives 100 hUSD",
    (await v.token.balanceOf!(v.wallet.address)) === units(100),
  );
  check(
    "and 0.0001 ETH",
    (await chain.getBalance(v.wallet.address)) === parseEther("0.0001"),
  );
  const second = await relayer
    .drip(v.wallet.address)
    .catch((e: Error) => e.message);
  check(
    "a second drip is refused",
    String(second).startsWith("already-given"),
    second,
  );

  await v.shields.deposit(HUSD, units(90));
  const nonce = await chain.getTransactionCount(v.wallet.address);
  const purse = await chain.getBalance(v.wallet.address);
  say(`shielded 90 hUSD; the visitor's account has sent ${nonce} transactions`);

  const payee = Wallet.createRandom().address;
  const landed: { name: string; txHash: string }[] = [];
  const spend = async (
    name: string,
    act: () => Promise<{ txHash: string }>,
  ) => {
    const t = Date.now();
    const { txHash } = await act();
    landed.push({ name, txHash });
    say(`${name} landed in ${((Date.now() - t) / 1000).toFixed(1)}s`);
  };
  const leaf = (n: number) => noteWorth(v.spends, units(n));
  await spend("withdraw", async () =>
    v.spends.withdraw(await leaf(90), units(20), payee),
  );
  await spend("private send", async () => {
    const next = await v.spends.nextAddress(await v.spends.sync());
    return v.spends.transfer(await leaf(70), next.address, units(30), [1n, 2n]);
  });
  await spend("split", async () => v.spends.split(await leaf(40), units(15)));
  await spend("join", async () => {
    return v.spends.join(await leaf(15), await leaf(25));
  });
  await spend("withdraw", async () =>
    v.spends.withdraw(await leaf(40), units(7), payee),
  );

  check(
    "the payee got the exact amount",
    (await v.token.balanceOf!(payee)) === units(27),
    await v.token.balanceOf!(payee),
  );
  for (const { name, txHash } of landed) {
    const tx = await chain.getTransaction(txHash);
    check(`the relayer sent the ${name}`, tx?.from === address, tx?.from);
  }
  check(
    "the visitor's account sent nothing after the shield",
    (await chain.getTransactionCount(v.wallet.address)) === nonce,
  );
  check(
    "and paid nothing",
    (await chain.getBalance(v.wallet.address)) === purse,
  );

  const spends = v.relayed.filter((c) => c.data.length > 10);
  const idle = async () => ({
    sent: await chain.getTransactionCount(address),
    wei: await chain.getBalance(address),
  });
  await until("a quiet relayer", async () => {
    const a = await idle();
    await wait(9_000);
    return (await idle()).sent === a.sent;
  });
  const before = await idle();
  const context = { planId: "", nullifiers: [], commitments: [] };
  const again = await relayer.submit(spends[0]!, context);
  check(
    "a repeat returns the same hash",
    "txHash" in again && again.txHash === landed[0]!.txHash,
    JSON.stringify(again),
  );
  await stop(service);
  service = startRelayer();
  await until("the relayer again", () => relayer.info());
  const later = await relayer.submit(spends[0]!, context);
  check(
    "also after a restart",
    "txHash" in later && later.txHash === landed[0]!.txHash,
    JSON.stringify(later),
  );

  const proof = spends.at(-1)!.data;
  const mid = proof.length - 2_000;
  const flipped =
    proof.slice(0, mid) +
    (proof[mid] === "0" ? "1" : "0") +
    proof.slice(mid + 1);
  for (const [name, call] of [
    ["another contract", { to: HUSD, data: proof }],
    ["a deposit call", { to: config.pool, data: `0x${"5".repeat(8)}` }],
    ["bytes after the call", { to: config.pool, data: `${proof}00` }],
    ["a cut call", { to: config.pool, data: proof.slice(0, -64) }],
  ] as const) {
    const answer = await relayer.submit(call, context);
    check(
      `junk is refused: ${name}`,
      answer.status === "not-sent",
      JSON.stringify(answer),
    );
  }
  const state = readFileSync(join(stateDir, "state.json"), "utf8");
  await rmState();
  const spent = await relayer.submit(spends[0]!, context);
  check(
    "a spent note is refused with the pool's own error",
    "errorName" in spent && spent.errorName === "NullifierAlreadySpent",
    JSON.stringify(spent),
  );
  const broken = await relayer.submit(
    { to: config.pool, data: flipped },
    context,
  );
  check(
    "a broken proof is refused",
    broken.status === "not-sent" &&
      /^(refused-by-pool|[A-Z])/.test(broken.detail),
    JSON.stringify(broken),
  );
  const after = await idle();
  check(
    "repeats and junk cost no gas",
    after.sent === before.sent && after.wei === before.wei,
    `${before.sent} ${after.sent} ${before.wei - after.wei} wei`,
  );

  writeFileSync(join(stateDir, "pause"), "");
  check(
    "the pause file pauses it",
    (await paused()) === "paused by the operator",
  );
  const held = await relayer.submit(spends[1]!, context);
  check(
    "and a spend is told so",
    held.status === "not-sent" && held.detail.startsWith("paused"),
    JSON.stringify(held),
  );
  rmSync(join(stateDir, "pause"));
  check("removing it resumes", (await paused()) === null);
  await chain.send("anvil_setNextBlockBaseFeePerGas", [toBeHex(5_000_000_000)]);
  await until("dear gas to pause it", async () =>
    (await paused())?.includes("gas costs more"),
  );
  check("dear gas pauses it", true);
  await chain.send("anvil_setNextBlockBaseFeePerGas", [toBeHex(100_000)]);
  await until("cheap gas to resume it", async () => (await paused()) === null);
  check("cheap gas resumes it", true);

  const secret = readFileSync(join(stateDir, "key"), "utf8").trim().slice(2);
  const secrets = [
    secret,
    v.wallet.address,
    payee,
    spends[0]!.data.slice(0, 200),
    landed[0]!.txHash,
  ];
  const inLog = secrets.filter((s) =>
    relayerLog().toLowerCase().includes(s.toLowerCase().replace(/^0x/, "")),
  );
  check(
    "its log holds no key, address, hash or call",
    inLog.length === 0,
    `${inLog.length} found`,
  );
  check(
    "its state holds no visitor address outside the signed transactions",
    !state
      .replace(/"raw":"0x[0-9a-f]+"/g, "")
      .toLowerCase()
      .includes(v.wallet.address.slice(2).toLowerCase()),
  );
  transport.close();

  async function rmState(): Promise<void> {
    await stop(service);
    rmSync(join(stateDir, "state.json"));
    service = startRelayer();
    await until("the relayer with no memory", () => relayer.info());
  }
}

run("RELAYER CHECK", main);
