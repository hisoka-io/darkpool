// The live check: A shields 100 hUSD into the deployed Sepolia pool (testnet only), pays 30 to B, reloads the page and
// cashes 20 out to a fresh address. B only reads, and then holds 30 more than before; A, opened from its phrase in a
// clean browser, 50 more. Each wallet runs in its page's worker, and the deployed contracts check every proof.
//
// By default it runs on a local fork it starts and stops, with fresh keys it funds there. Settings:
//   PORT           serves the page (18810 unless set); the fork listens on the next port up
//   FORK_URL       the node the fork reads its state from
//   RPC_URL        a node to use in place of a new fork
//   KEY_FILE       A's private key, 0x-prefixed; PHRASE_A_FILE and PHRASE_B_FILE hold the two wallet phrases. Each file
//                  is mode 600. On a fork, whatever is left out is made fresh
//   LIVE=1         on Sepolia itself, over the wallet's own two nodes unless RPC_URL names one: the three files are then
//                  required and A pays with its own funds
//   PLANT=balance  expects a wrong balance for B, PLANT=proof flips one byte of each proof: both must fail (fork only)
import { closeSync, fstatSync, openSync, readFileSync } from "node:fs";
import { setTimeout as sleep } from "node:timers/promises";
import { formatEther, formatUnits, Mnemonic, Wallet } from "ethers";
import {
  fund,
  isLocalFork,
  read,
  rpc,
  SEPOLIA,
  SEPOLIA_RPC,
  startFork,
} from "./fork.mjs";

const TOKEN = "0x3EDc4CdE13C5A1784E7e2b427094C473210356c8";
const husd = (whole) => BigInt(whole) * 10n ** 6n;
const text = (amount) => `${formatUnits(amount, 6)} hUSD`;
const [SHIELD, PAY, WITHDRAW] = [husd(100), husd(30), husd(20)];
const FORK_FUNDS = husd(1_000);
const VISIT_TIMEOUT_MS = 600_000;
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

/** A browser of its own, which makes some calls per visit; every visit after the first is a reload. */
async function person(browser, url, say) {
  const context = await browser.newContext();
  const page = await context.newPage();
  let job;
  await page.exposeFunction("howlJob", () => job);
  await page.exposeFunction("howlSay", say);
  page.on("pageerror", (err) => say(`page error: ${err.message}`));
  let visited = false;
  const visit = async (next) => {
    job = next;
    if (visited) await page.reload();
    else await page.goto(`${url}?check=live`);
    visited = true;
    let timer;
    const late = new Promise((_, no) => {
      timer = setTimeout(
        () => no(new Error(`nothing after ${VISIT_TIMEOUT_MS} ms`)),
        VISIT_TIMEOUT_MS,
      );
    });
    const result = await Promise.race([
      page.evaluate(() => window.result),
      late,
    ]).finally(() => clearTimeout(timer));
    if (!result.ok) throw new Error(result.error);
    return result.value;
  };
  return { visit, close: () => context.close() };
}

function report(say, who, r) {
  const s = (ms) => `${(ms / 1000).toFixed(1)} s`;
  const calls = r.answers.map(({ call, ms }) => `${call} ${s(ms)}`).join(", ");
  say(
    `${who}: opened in ${s(r.openMs)}; ${calls}; longest freeze of the page ${r.longestFreezeMs.toFixed(0)} ms`,
  );
}

const answer = (r, call) => r.answers.findLast((a) => a.call === call).answer;
const balance = (r) =>
  answer(r, "balance").tokens.find((t) => t.symbol === "hUSD").total;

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
    if (!process.env.RPC_URL && process.env.LIVE !== "1") {
      fork = await startFork({ port: port + 1, forkUrl: process.env.FORK_URL });
      say(`fork at block ${fork.latest}, finalized ${fork.finalized}`);
    }
    const url = fork?.url ?? process.env.RPC_URL ?? SEPOLIA_RPC;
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
    const rpcUrl = process.env.RPC_URL ?? fork?.url;
    const join = async () => {
      const p = await person(browser, site.url, say);
      people.push(p);
      return p;
    };
    const visit = async (who, name, job) => {
      const r = await who.visit({ rpcUrl, ...job }).catch((err) => {
        throw new Error(`${name}: ${err.message}`);
      });
      report(say, name, r);
      return r;
    };
    const asA = { key, flipProof: plant === "proof" };
    const reads = [["balance"]];

    const b = await join();
    const met = await visit(b, "B", {
      phrase: phraseB,
      calls: [["newAddress"], ...reads],
    });
    const a = await join();
    const start = balance(
      await visit(a, "A, before", { phrase: phraseA, calls: reads }),
    );
    const paid = await visit(a, "A shields and pays", {
      ...asA,
      phrase: phraseA,
      calls: [
        ["shield", "hUSD", SHIELD],
        ...reads,
        ["pay", "hUSD", PAY, answer(met, "newAddress")],
        ...reads,
      ],
    });
    expect(
      "A after the shield",
      balance({ answers: paid.answers.slice(0, 2) }),
      start + SHIELD,
    );
    expect("A after the payment", balance(paid), start + SHIELD - PAY);

    const to = Wallet.createRandom().address;
    const out = await visit(a, "A, reloaded, cashes out", {
      ...asA,
      calls: [
        ["pending"],
        ...reads,
        ["cashOut", "hUSD", WITHDRAW, to],
        ...reads,
        ["pending"],
      ],
    });
    const left = start + SHIELD - PAY - WITHDRAW;
    expect(
      "A after the reload",
      balance({ answers: out.answers.slice(0, 2) }),
      start + SHIELD - PAY,
    );
    expect("A after the cash out", balance(out), left);
    if (
      answer(out, "cashOut").status !== "paid" ||
      answer(out, "pending") !== null
    )
      throw new Error("the cash out is not told as paid and done");

    // One of the machines behind a public node can answer a block late.
    let arrived = 0n;
    for (let i = 0; i < PAYOUT_READS && arrived === 0n; i++) {
      if (i > 0) await sleep(1_000);
      arrived = await read(url, TOKEN, "balanceOf", [to]);
    }
    expect(`the fresh address ${to}`, arrived, WITHDRAW);
    const paidB = await visit(b, "B, reloaded", { calls: reads });
    expect(
      "B",
      balance(paidB),
      balance(met) + PAY + (plant === "balance" ? 1n : 0n),
    );
    const again = await visit(
      await join(),
      "A from its phrase in a clean browser",
      {
        phrase: phraseA,
        calls: reads,
      },
    );
    expect("A from its phrase in a clean browser", balance(again), left);

    const after = await funds();
    const hashes = [...paid.hashes, ...out.hashes];
    let gas = 0;
    for (const hash of hashes) {
      const { status, gasUsed } = await rpc(url, "eth_getTransactionReceipt", [
        hash,
      ]);
      if (status !== "0x1") throw new Error(`${hash} reverted`);
      gas += Number(gasUsed);
    }
    say(
      `A sent ${hashes.length} transactions: ${gas} gas, ${formatEther(before.wei - after.wei)} ETH in fees`,
    );
    for (const [name, r, call] of [
      ["shield", paid, "shield"],
      ["payment", paid, "pay"],
      ["cash out", out, "cashOut"],
    ])
      say(`${name}: ${answer(r, call).txHash}`);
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
