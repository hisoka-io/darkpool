// The live check: account A shields 100 hUSD into the deployed Sepolia pool (testnet only), pays 30 to B, reloads the
// page and withdraws 20 to a fresh address. B then reads 30 more than before, and A, opened from its phrase in a clean
// browser context, 50 more. Every proof is made in the page and checked by the deployed contracts.
//
// By default it runs on a local fork it starts and stops, with fresh keys it funds there. Settings:
//   PORT           serves the page (18810 unless set); the fork listens on the next port up
//   FORK_URL       the node the fork reads its state from
//   RPC_URL        a node to use in place of a new fork
//   KEY_FILE       A's private key, 0x-prefixed; PHRASE_A_FILE and PHRASE_B_FILE hold the two wallet phrases. Each file
//                  is mode 600. On a fork, whatever is left out is made fresh
//   LIVE=1         for a node that is no local fork: the three files are then required and A pays with its own funds
//   PLANT=balance  expects a wrong balance for B, PLANT=proof flips one byte of each proof: both must fail (fork only)
import { closeSync, fstatSync, openSync, readFileSync } from "node:fs";
import { setTimeout as sleep } from "node:timers/promises";
import { formatEther, formatUnits, Mnemonic, Wallet } from "ethers";
import { fund, isLocalFork, read, rpc, SEPOLIA, startFork } from "./fork.mjs";

const CONFIG = {
  chainId: String(SEPOLIA),
  pool: "0x17621323035148285F78638da2E28312f92D6250",
  keystore: "0xCE8F0E59111ee1D3439512f4f0f13E354999f2cb",
  startBlock: 12327852,
};
const TOKEN = "0x3EDc4CdE13C5A1784E7e2b427094C473210356c8";
const husd = (whole) => BigInt(whole) * 10n ** 6n;
const text = (amount) => `${formatUnits(amount, 6)} hUSD`;
const [SHIELD, PAY, WITHDRAW] = [husd(100), husd(30), husd(20)];
const FORK_FUNDS = husd(1_000);
const ACTION_TIMEOUT_MS = 600_000;
const PAYOUT_READS = 30;

function secretFile(name) {
  const file = process.env[name];
  if (file === undefined) return undefined;
  const fd = openSync(file, "r");
  try {
    if ((fstatSync(fd).mode & 0o177) !== 0)
      throw new Error(`${name}: the file must be mode 600; chmod 600 it`);
    return readFileSync(fd, "utf8").trim();
  } finally {
    closeSync(fd);
  }
}

function readSecrets(onFork) {
  const files = {
    KEY_FILE: () => Wallet.createRandom().privateKey,
    PHRASE_A_FILE: () => Wallet.createRandom().mnemonic.phrase,
    PHRASE_B_FILE: () => Wallet.createRandom().mnemonic.phrase,
  };
  const [key, phraseA, phraseB] = Object.entries(files).map(([name, fresh]) => {
    const held = secretFile(name);
    if (held === undefined && !onFork)
      throw new Error(`set ${name}: this run spends real testnet funds`);
    return held ?? fresh();
  });
  if (!/^0x[0-9a-fA-F]{64}$/.test(key))
    throw new Error("KEY_FILE does not hold one 0x-prefixed private key");
  if (![phraseA, phraseB].every((p) => Mnemonic.isValidMnemonic(p)))
    throw new Error("a phrase file does not hold one BIP-39 phrase");
  if (phraseA === phraseB) throw new Error("A and B share one phrase");
  return { key, phraseA, phraseB };
}

/** A browser context of its own with one page, which runs one action per load. */
async function person(browser, url, wallet, say) {
  const context = await browser.newContext();
  const page = await context.newPage();
  let job;
  await page.exposeFunction("howlJob", () => job);
  await page.exposeFunction("howlSay", say);
  page.on("pageerror", (err) => say(`page error: ${err.message}`));
  let loaded = false;
  const run = async (action, fields = {}) => {
    job = { ...wallet, action, ...fields };
    const start = performance.now();
    if (loaded) await page.reload();
    else await page.goto(`${url}?check=live`);
    loaded = true;
    let timer;
    const late = new Promise((_, no) => {
      timer = setTimeout(
        () => no(new Error(`${action}: nothing after ${ACTION_TIMEOUT_MS} ms`)),
        ACTION_TIMEOUT_MS,
      );
    });
    const result = await Promise.race([
      page.evaluate(() => window.result),
      late,
    ]).finally(() => clearTimeout(timer));
    if (!result.ok) throw new Error(`${action}: ${result.error}`);
    return { ...result.value, totalMs: performance.now() - start };
  };
  return { run, close: () => context.close() };
}

function report(say, who, action, r) {
  const s = (ms) => `${(ms / 1000).toFixed(1)} s`;
  say(
    `${who} ${action}: ${s(r.totalMs)} with the page load (warm-up ${s(r.warmUpMs)}, action ${s(r.actionMs)}, closing sync ${s(r.syncMs)})`,
  );
  if (r.proofs.length > 0)
    say(
      `  proofs: ${r.proofs.map((p) => `${p.circuit} ${s(p.ms)}`).join(", ")}`,
    );
  for (const t of r.transactions) say(`  ${t.name} ${t.hash} gas ${t.gasUsed}`);
  const calls = Object.entries(r.calls).map(([method, n]) => `${method} ${n}`);
  say(`  node calls before the closing sync: ${calls.join(", ")}`);
}

export async function live(browser, serve, port) {
  const plant = process.env.PLANT;
  if (![undefined, "balance", "proof"].includes(plant))
    throw new Error("PLANT is balance or proof");
  const hidden = [];
  // A refused call's error carries the whole call data, so long lines are cut.
  const clean = (lines) =>
    hidden
      .reduce((out, h) => out.replaceAll(h, "[hidden]"), String(lines))
      .replace(/^(.{500}).+$/gm, "$1 ...");
  const say = (line) => console.log(clean(line));
  if (process.env.RPC_URL) hidden.push(process.env.RPC_URL);

  let fork = null;
  let site = null;
  const people = [];
  const expect = (what, got, want) => {
    say(`${got === want ? "ok  " : "FAIL"} ${what}: ${text(got)}`);
    if (got !== want) throw new Error(`${what}: want ${text(want)}`);
  };
  try {
    if (!process.env.RPC_URL) {
      fork = await startFork({ port: port + 1, forkUrl: process.env.FORK_URL });
      say(`fork at block ${fork.latest}, finalized ${fork.finalized}`);
    }
    const url = fork?.url ?? process.env.RPC_URL;
    const onFork = await isLocalFork(url);
    if (onFork === (process.env.LIVE === "1"))
      throw new Error(
        onFork
          ? "LIVE=1 is set and the node is a local fork: name the node in RPC_URL"
          : "RPC_URL is no local fork: set LIVE=1 to send there",
      );
    if (!onFork && plant !== undefined)
      throw new Error("PLANT runs on a local fork only");
    const chain = BigInt(await rpc(url, "eth_chainId"));
    if (chain !== SEPOLIA) throw new Error(`RPC_URL serves chain ${chain}`);

    const { key, phraseA, phraseB } = readSecrets(onFork);
    hidden.push(key, key.slice(2), phraseA, phraseB);
    const sender = new Wallet(key).address;
    const funds = async () => ({
      wei: BigInt(await rpc(url, "eth_getBalance", [sender, "latest"])),
      tokens: await read(url, TOKEN, "balanceOf", [sender]),
    });
    if (onFork) await fund(url, sender, TOKEN, FORK_FUNDS);
    const before = await funds();
    say(
      `${onFork ? "local fork" : "SEPOLIA"}, A sends from ${sender}: ${formatEther(before.wei)} ETH, ${text(before.tokens)}`,
    );
    if (before.wei === 0n || before.tokens < SHIELD)
      throw new Error(`A needs ETH for gas and ${text(SHIELD)}`);

    site = await serve(true, port);
    const deployment = { rpcUrl: url, config: CONFIG, token: TOKEN };
    const open = async (wallet) => {
      const p = await person(
        browser,
        site.url,
        { ...deployment, ...wallet },
        say,
      );
      people.push(p);
      return p;
    };
    const sent = [];
    const act = async (who, name, action, fields) => {
      const minBlock = Math.max(0, ...sent.map((t) => t.blockNumber));
      const r = await who.run(action, { ...fields, minBlock });
      sent.push(...r.transactions);
      report(say, name, action, r);
      if (r.heldApart > 0)
        throw new Error(`${name}: the restore holds ${r.heldApart} rows apart`);
      return { ...r, balance: BigInt(r.balance) };
    };

    const b = await act(await open({ phrase: phraseB }), "B", "sync");
    const a = await open({
      phrase: phraseA,
      key,
      flipProof: plant === "proof",
    });
    const start = (await act(a, "A", "sync")).balance;
    const shielded = await act(a, "A", "shield", { amount: String(SHIELD) });
    expect("A after the shield", shielded.balance, start + SHIELD);
    const paid = await act(a, "A", "pay", {
      amount: String(PAY),
      to: b.address,
    });
    expect("A after the payment", paid.balance, start + SHIELD - PAY);
    const to = Wallet.createRandom().address;
    const out = await act(a, "A", "withdraw", { amount: String(WITHDRAW), to });
    const left = start + SHIELD - PAY - WITHDRAW;
    expect("A after a reload and the withdrawal", out.balance, left);

    // One of the machines behind a public node can answer a block late.
    let arrived = 0n;
    for (let i = 0; i < PAYOUT_READS && arrived === 0n; i++) {
      if (i > 0) await sleep(1_000);
      arrived = await read(url, TOKEN, "balanceOf", [to]);
    }
    expect(`the fresh address ${to}`, arrived, WITHDRAW);
    const paidB = await act(await open({ phrase: phraseB }), "B", "sync");
    expect(
      "B from its phrase in a clean context",
      paidB.balance,
      b.balance + PAY + (plant === "balance" ? 1n : 0n),
    );
    const again = await act(await open({ phrase: phraseA }), "A", "sync");
    expect("A from its phrase in a clean context", again.balance, left);
    const after = await funds();
    const gas = sent.reduce((sum, t) => sum + t.gasUsed, 0);
    say(
      `A sent ${sent.length} transactions: ${gas} gas, ${formatEther(before.wei - after.wei)} ETH in fees`,
    );
  } catch (err) {
    const failed = new Error();
    failed.stack = clean(err.stack ?? err);
    throw failed;
  } finally {
    for (const p of people) await p.close();
    site?.close();
    await fork?.stop();
  }
}
