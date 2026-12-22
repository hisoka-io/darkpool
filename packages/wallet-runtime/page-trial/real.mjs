// The guide held against the real wallet: this page, its worker, a local fork of Sepolia with fresh keys, testnet only.
// Usage: PORT=18885 node real.mjs [case...]; the fork listens on PORT+1. Without names every case runs.
import { setTimeout as sleep } from "node:timers/promises";
import { Contract, JsonRpcProvider, Wallet, parseUnits } from "ethers";
import { fund, read, rpc, startFork } from "../browser-check/fork.mjs";
import { browser, claim, finish, open, seen, serve, text } from "./kit.mjs";

const PORT = Number(process.env.PORT ?? 18885);
const TOKEN = "0x3EDc4CdE13C5A1784E7e2b427094C473210356c8";
const hUSD = (n) => parseUnits(String(n), 6);
const fork = process.env.RPC_URL
  ? { url: process.env.RPC_URL, stop: async () => {} }
  : await startFork({ port: PORT + 1 });
const node = new JsonRpcProvider(fork.url, 11155111, {
  staticNetwork: true,
  cacheTimeout: -1,
});
const site = await serve({ port: PORT });
const chrome = await browser();
const say = (...line) =>
  console.log(
    ...line.map((l) =>
      typeof l === "string"
        ? l
        : JSON.stringify(l, (_, v) => (typeof v === "bigint" ? `${v}n` : v)),
    ),
  );

const account = async (tokens = 5_000) => {
  const wallet = Wallet.createRandom();
  if (tokens) await fund(fork.url, wallet.address, TOKEN, hUSD(tokens));
  return wallet;
};
const trialOf = (keys, extra = {}) => ({
  worker: { rpcUrls: [fork.url, fork.url], ...extra },
  ...(keys
    ? { metamask: { rpc: fork.url, keys: keys.map((k) => k.privateKey) } }
    : {}),
});
/** Presses a button and waits until the page says it is done or failed. */
async function press(page, selector, wait = 240_000) {
  const before = await page.evaluate(() => ({
    steps: window.page.steps.length,
    results: window.page.results.length,
    errors: window.page.errors.length,
    windows: window.ethereum?.trial.windows ?? 0,
  }));
  await page.evaluate(() => {
    document.getElementById("result").textContent = "";
  });
  await page.click(selector);
  await page.waitForFunction(
    () =>
      / (done: |failed$)|failed$/.test(
        document.getElementById("result").textContent,
      ),
    null,
    { timeout: wait },
  );
  return page.evaluate(
    (was) => ({
      says: document.getElementById("error").textContent,
      error: window.page.errors.slice(was.errors).at(-1),
      result: window.page.results.slice(was.results).at(-1),
      steps: window.page.steps
        .slice(was.steps)
        .map((s) =>
          [s.step, s.why ?? s.by ?? s.action].filter(Boolean).join(":"),
        )
        .join(" "),
      windows: (window.ethereum?.trial.windows ?? 0) - was.windows,
    }),
    before,
  );
}
const fill = (page, id, value) => page.fill(`#${id}`, String(value));
const metamask = (page, body) =>
  page.evaluate(`(() => { const m = window.ethereum.trial; ${body} })()`);
const totals = async (page) => {
  await press(page, "#refresh");
  return text(page, "balances");
};
const shared = {};

const cases = {
  async first() {
    const a = await account();
    const outside = [];
    const context = await chrome.newContext();
    context.on("response", async (res) => {
      if (!res.url().startsWith(site.url) && !res.url().startsWith(fork.url))
        outside.push({
          url: res.url(),
          bytes: Number(res.headers()["content-length"] ?? 0),
        });
    });
    const page = await open(context, site.url, trialOf([a]));
    const opened = await page.evaluate(() => window.page.openedAt);
    say(
      "open",
      await page.evaluate(() => window.page.results[0]),
      "isolated",
      await page.evaluate(() => crossOriginIsolated),
    );
    say(
      "served while opening",
      site
        .files()
        .filter((f) => f.at <= opened)
        .map((f) => `${f.name} ${f.bytes}`)
        .join(", "),
    );
    say(
      "bytes to open",
      site
        .files()
        .filter((f) => f.at <= opened)
        .reduce((n, f) => n + f.bytes, 0),
      "outside",
      outside,
    );
    let got = await press(page, "#refresh");
    say("balance", got.result);
    got = await press(page, "#shield button");
    claim(
      "shield with no account says NO_ACCOUNT",
      got.error?.code === "NO_ACCOUNT",
      got.error,
    );
    say("visitor sees:", got.says);
    await press(page, "#connect");
    say("account", await text(page, "account"));
    await metamask(page, `m.switchChain("0x1")`);
    got = await press(page, "#shield button");
    claim(
      "another network says WRONG_NETWORK, nothing asked of the account",
      got.error?.code === "WRONG_NETWORK" && got.windows === 0,
      { ...got.error, windows: got.windows },
    );
    await press(page, "#switch");
    await metamask(page, `m.decline = 1`);
    got = await press(page, "#shield button");
    claim(
      "declining the approval says DECLINED",
      got.error?.code === "DECLINED",
      got.error,
    );
    claim(
      "err.sentence is for a person to read",
      !/^[A-Z_]+: |0x[0-9a-f]{100}/.test(got.error?.sentence ?? "x: "),
      got.error?.sentence,
    );
    got = await press(page, "#shield button");
    claim(
      "shield: 2 transactions, one window each",
      got.result?.got.transactions === 2 && got.windows === 2,
      {
        ...got.result,
        steps: got.steps,
        windows: got.windows,
        error: got.error,
      },
    );
    say(
      "bytes after the first proof",
      site.served(),
      "outside",
      outside,
      "files",
      site
        .files()
        .map((f) => `${f.name} ${f.bytes}`)
        .join(", "),
    );
    say("balances", await totals(page));
    const b = await open(await chrome.newContext(), site.url, trialOf(null));
    await press(b, "#new");
    const to = await text(b, "address");
    say("address length", to.length, to.slice(0, 24));
    await fill(page, "payTo", to);
    await fill(page, "payAmount", 30);
    got = await press(page, "#pay button");
    claim(
      "pay: 1 or 2 transactions, one window each",
      got.result &&
        got.result.got.transactions <= 2 &&
        got.windows === got.result.got.transactions,
      {
        ...got.result,
        steps: got.steps,
        windows: got.windows,
        error: got.error,
      },
    );
    say("payee holds", await totals(b));
    await fill(b, "payAmount", 1);
    await fill(b, "payTo", to);
    got = await press(b, "#pay button");
    claim(
      "pay with no account and no relayer says NO_ACCOUNT",
      got.error?.code === "NO_ACCOUNT",
      got.error,
    );
    const fresh = Wallet.createRandom().address;
    await fill(page, "cashTo", fresh);
    got = await press(page, "#cash button");
    claim(
      "cash out: 1 or 2 transactions, paid",
      got.result?.got.status === "paid" && got.result.got.transactions <= 2,
      {
        ...got.result,
        steps: got.steps,
        windows: got.windows,
        error: got.error,
      },
    );
    claim(
      "the fresh address holds 20",
      (await read(fork.url, TOKEN, "balanceOf", [fresh])) === hUSD(20),
    );
    const words = await page.evaluate(async () => {
      document.getElementById("show").click();
      await new Promise((r) => setTimeout(r, 300));
      return document.getElementById("phrase").textContent;
    });
    claim("show my phrase gives 12 words", words.split(" ").length === 12);
    Object.assign(shared, { a, words, to });
    const codes = [];
    for (let i = 1; i < 22; i++)
      codes.push((await press(b, "#new")).error?.code ?? "ok");
    claim(
      "20 unpaid addresses in a row, then ADDRESS_LIMIT (one was paid)",
      codes.indexOf("ADDRESS_LIMIT") === 19 ||
        codes.indexOf("ADDRESS_LIMIT") === 20,
      codes.join(" "),
    );
    say("the 21st says", (await press(b, "#new")).says);
    await b.context().close();
    await context.close();
  },
  async restored() {
    if (!shared.words) await cases.first();
    const context = await chrome.newContext();
    const page = await open(context, site.url, trialOf([shared.a]));
    await fill(
      page,
      "typed",
      `  ${shared.words.toUpperCase().replaceAll(" ", "  ")} `,
    );
    say("open typed phrase", await press(page, "#open button"));
    say("balances from the phrase", await totals(page));
    await press(page, "#connect");
    await fill(page, "payAmount", 5);
    await fill(page, "payTo", shared.to);
    const got = await press(page, "#pay button");
    claim(
      "the first payment after opening from a phrase takes 4 transactions, and says why",
      got.result?.got.transactions === 4 &&
        /preparing:restored/.test(got.steps),
      {
        ...got.result,
        steps: got.steps,
        windows: got.windows,
        error: got.error,
      },
    );
    await fill(page, "payAmount", 1);
    const next = await press(page, "#pay button");
    say("the next payment", {
      ...next.result,
      steps: next.steps,
      error: next.error,
    });
    await context.close();
  },
  async inputs() {
    const a = await account();
    const page = await open(await chrome.newContext(), site.url, trialOf([a]));
    await press(page, "#connect");
    await fill(page, "shieldAmount", 50);
    await press(page, "#shield button");
    const ask = async (what, fields, button) => {
      for (const [id, value] of Object.entries(fields))
        await fill(page, id, value);
      const from = Date.now();
      const { says, error, result, steps } = await press(page, button);
      say(
        `${what} -> ${error ? error.code : JSON.stringify(result.got, (_, v) => (typeof v === "bigint" ? `${v}` : v))} in ${Date.now() - from} ms; visitor sees: ${says}; context ${JSON.stringify(error?.context)}; steps ${steps}`,
      );
      return error;
    };
    const eth = Wallet.createRandom().address;
    await ask(
      "pay to an Ethereum address",
      { payAmount: 1, payTo: eth },
      "#pay button",
    );
    await ask(
      "cash out to a hiso1 address",
      { cashAmount: 1, cashTo: shared.to ?? "hiso1qqqq" },
      "#cash button",
    );
    await ask(
      "pay to a cut address",
      { payTo: (shared.to ?? "hiso1qqqqqqqqqqqqqqqqqqqqqqqqqq").slice(0, -3) },
      "#pay button",
    );
    await ask(
      "pay nothing",
      { payAmount: 0, payTo: shared.to ?? "hiso1qqqq" },
      "#pay button",
    );
    await ask("pay 1.1234567", { payAmount: "1.1234567" }, "#pay button");
    await ask("pay an empty amount", { payAmount: "" }, "#pay button");
    if (shared.to)
      await ask(
        "pay more than held",
        { payAmount: 51, payTo: shared.to },
        "#pay button",
      );
    await ask(
      "cash out more than held",
      { cashAmount: 51, cashTo: eth },
      "#cash button",
    );
    await ask(
      "shield more than the account holds",
      { shieldAmount: 9_999 },
      "#shield button",
    );
    const above = await ask(
      "shield above the cap",
      { shieldAmount: 4_000 },
      "#shield button",
    );
    claim(
      "context.max is a string in the smallest unit",
      above?.code === "ABOVE_LIMIT" && /^\d+$/.test(above.context.max),
      above?.context,
    );
    await ask(
      "shield more than one deposit carries, hETH held none",
      { shieldAmount: 1_001 },
      "#shield button",
    );
    const daily = await ask(
      "cash out above what may leave today",
      { cashAmount: 4_000_000, cashTo: eth },
      "#cash button",
    );
    say("the daily limit when more is asked than held", daily?.context ?? null);
    const poor = await account(0);
    await rpc(fork.url, "anvil_setBalance", [poor.address, "0x0"]);
    await fund(fork.url, poor.address, TOKEN, hUSD(100));
    await rpc(fork.url, "anvil_setBalance", [poor.address, "0x0"]);
    const page2 = await open(
      await chrome.newContext(),
      site.url,
      trialOf([poor]),
    );
    await press(page2, "#connect");
    const broke = await press(page2, "#shield button");
    claim(
      "an account with hUSD and no test ETH says NO_GAS",
      broke.error?.code === "NO_GAS",
      broke.error,
    );
    say("an account with hUSD and no test ETH", {
      code: broke.error?.code,
      says: broke.says,
      context: broke.error?.context,
    });
    const empty = await account(0);
    const page3 = await open(
      await chrome.newContext(),
      site.url,
      trialOf([empty]),
    );
    await press(page3, "#connect");
    const none = await press(page3, "#shield button");
    say("an account with nothing", { code: none.error?.code, says: none.says });
    for (const p of [page, page2, page3]) await p.context().close();
  },
  async wrongPhrase() {
    const page = await open(await chrome.newContext(), site.url, trialOf(null));
    const old = await page.evaluate(
      () =>
        (window.__saved =
          window.page && document.getElementById("show").click()),
    );
    void old;
    await page.waitForFunction(
      () =>
        document.getElementById("phrase").textContent.split(" ").length === 12,
    );
    const mine = await text(page, "phrase");
    await fill(
      page,
      "typed",
      "legal winner thank year wave sausage worth useful legal winner thank yelow",
    );
    const got = await press(page, "#open button");
    say("wrong word", { code: got.error?.code, says: got.says });
    const after = await page.evaluate(async () => {
      document.getElementById("show").click();
      await new Promise((r) => setTimeout(r, 400));
      return document.getElementById("phrase").textContent;
    });
    claim(
      "the guide's order (isPhrase, show, close, forgetPhrase, open) keeps the old wallet when the typed phrase is wrong",
      after === mine,
      after === "" ? "the browser keeps no phrase any more" : "changed",
    );
    await page.reload();
    await page.waitForFunction(() => window.ready);
    const next = await page.evaluate(async () => {
      document.getElementById("show").click();
      await new Promise((r) => setTimeout(r, 400));
      return document.getElementById("phrase").textContent;
    });
    claim(
      "after a reload the visitor is back in the old wallet",
      next === mine,
      next === mine ? "" : "a new empty wallet opened without a word",
    );
    await page.context().close();
  },
  async clicks() {
    const a = await account();
    const page = await open(await chrome.newContext(), site.url, trialOf([a]));
    await press(page, "#connect");
    await fill(page, "shieldAmount", 100);
    await page.evaluate(() => {
      document.querySelector("#shield button").click();
      document.querySelector("#shield button").click();
    });
    await page.waitForFunction(
      () => window.page.results.some((r) => r.name === "shield"),
      null,
      { timeout: 120_000 },
    );
    say(
      "two clicks on shield",
      await seen(page),
      "windows",
      await metamask(page, "return m.windows"),
      "errors",
      await page.evaluate(() =>
        window.page.errors.map((e) => `${e.code} ${e.message}`),
      ),
    );
    claim(
      "two clicks shield once",
      (await totals(page)).startsWith("hUSD: 100.0"),
      await text(page, "balances"),
    );
    const other = Wallet.createRandom().address;
    await fill(page, "cashAmount", 10);
    await fill(page, "cashTo", other);
    await page.evaluate(() => {
      document.querySelector("#cash button").click();
      setTimeout(() => document.querySelector("#cash button").click(), 700);
    });
    await page.waitForFunction(
      () => window.page.results.some((r) => r.name === "cash out"),
      null,
      { timeout: 120_000 },
    );
    await sleep(1500);
    claim(
      "two clicks cash out once",
      (await read(fork.url, TOKEN, "balanceOf", [other])) === hUSD(10),
      String(await read(fork.url, TOKEN, "balanceOf", [other])),
    );
    say("visitor sees", await seen(page));
    await page.context().close();
  },
  async reload() {
    const a = await account();
    const context = await chrome.newContext();
    let page = await open(context, site.url, trialOf([a]));
    await press(page, "#connect");
    await fill(page, "shieldAmount", 100);
    const reloadWhen = async (step, extra = "") => {
      await page.evaluate(() => {
        window.page.steps.length = 0;
      });
      await page.evaluate(`(() => { ${extra} })()`);
      return page.waitForFunction(
        (s) => window.page.steps.some((x) => x.step === s),
        step,
        { timeout: 60_000, polling: 20 },
      );
    };
    // 1: while proving
    await page.click("#shield button");
    await reloadWhen("proving");
    await page.reload();
    await page.waitForFunction(() => window.ready, null, { timeout: 60_000 });
    say("reload while proving", {
      pending: await text(page, "pending"),
      state: await text(page, "state"),
      result: await text(page, "result"),
    });
    // 2: while the account's window is open, then nobody confirms
    await press(page, "#connect");
    await metamask(page, "m.waitMs = 600000");
    await page.click("#shield button");
    await reloadWhen("sending");
    await sleep(500);
    await page.reload();
    await page.waitForFunction(
      () =>
        /waiting|landed|nothing/.test(
          document.getElementById("pending").textContent,
        ),
      null,
      { timeout: 60_000 },
    );
    await sleep(1500);
    const says = await text(page, "pending");
    claim(
      "nothing was sent, and the page can start again",
      says === "nothing",
      says,
    );
    await press(page, "#connect");
    const again = await press(page, "#shield button");
    say("shield again", {
      code: again.error?.code,
      says: again.says,
      full: again.error?.message,
    });
    const canSend = await page.evaluate(
      () => !document.getElementById("sendPending").hidden,
    );
    const sent = await press(page, "#sendPending");
    say("sendPending offered", canSend, "->", {
      result: sent.result,
      error: sent.error,
      steps: sent.steps,
    });
    say("pending now", await page.evaluate(() => window.page.wallet.pending()));
    say("balances", await totals(page));
    // 3: right after the transaction went out
    const other = Wallet.createRandom().address;
    await fill(page, "cashAmount", 10);
    await fill(page, "cashTo", other);
    await page.evaluate(() => {
      window.page.steps.length = 0;
    });
    await page.click("#cash button");
    // `confirming` follows the account's answer: the cash out is out, and its block is still to come.
    await page.waitForFunction(
      () => window.page.steps.some((x) => x.step === "confirming"),
      null,
      { timeout: 60_000, polling: 5 },
    );
    await page.reload();
    await page.waitForFunction(
      () =>
        /waiting|landed|nothing/.test(
          document.getElementById("pending").textContent,
        ) && window.ready,
      null,
      { timeout: 90_000 },
    );
    say("reload after it went out", { pending: await text(page, "pending") });
    say("second look", await page.evaluate(() => window.page.wallet.pending()));
    say("receiver holds", await read(fork.url, TOKEN, "balanceOf", [other]));
    await context.close();
  },
  async second() {
    const context = await chrome.newContext();
    const one = await open(context, site.url, trialOf(null));
    const two = await open(context, site.url, trialOf(null));
    say(
      "second tab",
      await seen(two),
      await two.evaluate(() => window.page?.errors ?? "no wallet"),
    );
    say("second tab error", await text(two, "error"));
    await one.close();
    await two.reload();
    await two.waitForFunction(() => window.ready);
    claim(
      "after the first tab closes, a reload of the second opens",
      (await text(two, "state")) === "open",
      await seen(two),
    );
    await context.close();
  },
  async noheaders() {
    const bare = await serve({ port: PORT + 2, isolated: false });
    const time = async (url, name) => {
      const a = await account(1_000);
      const page = await open(await chrome.newContext(), url, trialOf([a]));
      await press(page, "#connect");
      await fill(page, "shieldAmount", 10);
      const spans = [];
      for (let i = 0; i < 3; i++) {
        const got = await press(page, "#shield button");
        if (got.error) say(name, got.error);
        const all = await page.evaluate(() => window.page.steps);
        const at = all.findLastIndex((s) => s.step === "proving");
        spans.push(all[at + 1].ms - all[at].ms);
      }
      say(name, {
        isolated: await page.evaluate(() => crossOriginIsolated),
        proofMs: spans,
      });
      await page.context().close();
      return spans.slice(1).reduce((x, y) => x + y) / 2;
    };
    const slow = await time(bare.url, "without the headers");
    const fast = await time(site.url, "with the headers");
    say("ratio of later proofs", (slow / fast).toFixed(1));
    bare.stop();
  },
  async limits() {
    const a = await account();
    const page = await open(await chrome.newContext(), site.url, trialOf([a]));
    await press(page, "#connect");
    for (let i = 0; i < 2; i++) {
      await fill(page, "shieldAmount", 1_000);
      const got = await press(page, "#shield button");
      if (got.error) say(got.error);
    }
    await rpc(fork.url, "evm_increaseTime", [86_400]);
    await rpc(fork.url, "evm_mine");
    const other = Wallet.createRandom().address;
    await fill(page, "cashAmount", 1_300);
    await fill(page, "cashTo", other);
    const got = await press(page, "#cash button");
    claim(
      "cash out above the fast limit is queued, until is a Date",
      got.result?.got.status === "queued" &&
        (await page.evaluate(
          () => window.page.results.at(-1).got.until instanceof Date,
        )),
      {
        ...got.result,
        steps: got.steps,
        windows: got.windows,
        error: got.error,
      },
    );
    say(
      "receiver holds before release",
      await read(fork.url, TOKEN, "balanceOf", [other]),
      "pending()",
      await page.evaluate(() => window.page.wallet.pending()),
    );
    if (got.result) {
      const { payout } = got.result.got;
      await page.reload();
      await page.waitForFunction(() => window.ready);
      say(
        "after a reload the page can still show the queued payout?",
        await page.evaluate(() => window.page.wallet.pending()),
      );
      const queue = new Contract(
        payout.queue,
        ["function release(uint256 id)"],
        a.connect(node),
      );
      say(
        "release too early",
        await queue.release.staticCall(payout.id).then(
          () => "accepted",
          (e) => e.shortMessage ?? e.message,
        ),
      );
      await rpc(fork.url, "evm_increaseTime", [86_401]);
      await rpc(fork.url, "evm_mine");
      const sent = await queue.release(payout.id).then(
        (tx) => tx.wait().then(() => "released"),
        (e) => e.shortMessage ?? e.message,
      );
      say(
        "release after a day",
        sent,
        "receiver holds",
        await read(fork.url, TOKEN, "balanceOf", [other]),
      );
    }
    await page.context().close();
  },
  async accounts() {
    const [a, b] = [await account(), await account()];
    const page = await open(
      await chrome.newContext(),
      site.url,
      trialOf([a, b]),
    );
    await press(page, "#connect");
    await metamask(page, "m.waitMs = 3000");
    await page.evaluate(() => {
      window.page.steps.length = 0;
    });
    const running = press(page, "#shield button", 260_000);
    await page.waitForFunction(
      () => window.page.steps.some((x) => x.step === "proving"),
      null,
      { timeout: 60_000, polling: 20 },
    );
    const from = Date.now();
    await metamask(page, "m.disconnect()");
    const got = await running.catch((e) => ({ thrown: e.message }));
    say(
      `site disconnected in the account before the deposit's window: after ${Math.round((Date.now() - from) / 1000)} s`,
      {
        code: got.error?.code,
        says: got.says,
        full: got.error?.message,
        steps: got.steps,
      },
    );
    claim(
      "nothing left the account: DECLINED, and nothing waits",
      got.error?.code === "DECLINED",
      await page.evaluate(() => window.page.wallet.pending()),
    );
    await page.context().close();
  },
  async twice() {
    // What a page framework does in development: it mounts, leaves and mounts again.
    const page = await open(await chrome.newContext(), site.url, trialOf(null));
    const said = await page.evaluate(async () => {
      const { start, savedPhrase } = window.trialPage;
      const from = performance.now();
      return start(await savedPhrase()).then(
        () => "opened twice",
        (e) =>
          `${e.code}: ${e.sentence} after ${Math.round(performance.now() - from)} ms`,
      );
    });
    say("the same page opens the wallet a second time without close()", said);
    const again = await page.evaluate(async () => {
      const { start, savedPhrase } = window.trialPage;
      await window.page.wallet.close();
      return start(await savedPhrase()).then(
        () => "opened",
        (e) => `${e.code}: ${e.sentence}`,
      );
    });
    claim(
      "after close() the same page opens it again",
      again === "opened",
      again,
    );
    await page.context().close();
  },
  async prover() {
    const a = await account();
    const context = await chrome.newContext();
    let refuse = true;
    const asked = new Set();
    await context.route(
      (url) => !/^(127\.0\.0\.1|localhost)$/.test(url.hostname),
      (route) => {
        asked.add(new URL(route.request().url()).hostname);
        return refuse ? route.abort() : route.continue();
      },
    );
    const page = await open(context, site.url, trialOf([a]));
    await press(page, "#connect");
    let got = await press(page, "#shield button");
    say("reference points out of reach", {
      ...got.error,
      windows: got.windows,
      steps: got.steps,
      asked: [...asked],
    });
    claim(
      "a download that stopped says PROVER, nothing waits",
      got.error?.code === "PROVER" &&
        (await page.evaluate(() => window.page.wallet.pending())) === null,
      got.error?.code,
    );
    refuse = false;
    got = await press(page, "#shield button");
    claim("and trying again works", got.result !== undefined, {
      ...got.result,
      error: got.error,
      windows: got.windows,
      steps: got.steps,
    });
    await context.close();
  },
  async stuck() {
    const a = await account();
    const page = await open(await chrome.newContext(), site.url, trialOf([a]));
    await press(page, "#connect");
    await fill(page, "shieldAmount", 100);
    await page.click("#shield button");
    await page.waitForFunction(
      () => window.page.steps.some((x) => x.step === "proving"),
      null,
      { timeout: 60_000, polling: 20 },
    );
    await rpc(fork.url, "evm_setIntervalMining", [0]);
    const from = Date.now();
    await page.waitForFunction(() => window.page.errors.length > 0, null, {
      timeout: 260_000,
    });
    say(
      `no block for ${Math.round((Date.now() - from) / 1000)} s`,
      await page.evaluate(() => window.page.errors.at(-1)),
    );
    await sleep(3000);
    say("visitor sees", await seen(page));
    await rpc(fork.url, "evm_setIntervalMining", [1]);
    await page.waitForFunction(
      () => /landed/.test(document.getElementById("pending").textContent),
      null,
      { timeout: 30_000 },
    );
    say(
      "and then",
      await text(page, "pending"),
      await page.evaluate(() => window.page.wallet.pending()),
    );
    await page.context().close();
  },
  async rows() {
    const file = process.env.ROWS;
    if (!file) return say("no ROWS file named");
    const withRows = await serve({
      port: PORT + 3,
      extra: { "/howl-rows.json": file },
    });
    for (const [name, extra, url] of [
      ["without rows", {}, withRows.url],
      ["with rows", { rows: "/howl-rows.json" }, withRows.url],
      ["rows 404", { rows: "/nothing.json" }, withRows.url],
    ]) {
      const page = await open(
        await chrome.newContext(),
        url,
        trialOf(null, extra),
      );
      const got = await press(page, "#refresh");
      say(name, {
        openMs: await page.evaluate(() => window.page.results[0].ms),
        balance: got.result ?? got.error,
      });
      await page.context().close();
    }
    withRows.stop();
  },
  async unreadable() {
    const damage = (page, only) =>
      page.evaluate(
        (logs) =>
          new Promise((ok, no) => {
            const open = indexedDB.open("howl-wallet");
            open.onsuccess = () => {
              const tx = open.result.transaction("rows", "readwrite");
              const rows = tx.objectStore("rows");
              let hit = 0;
              rows.getAllKeys().onsuccess = (e) => {
                for (const key of e.target.result)
                  if (key.includes(".logs.") === logs) {
                    hit++;
                    rows.put("AAAA", key);
                  }
              };
              tx.oncomplete = () => {
                open.result.close();
                ok(hit);
              };
              tx.onabort = no;
            };
          }),
        only === "logs",
      );
    for (const only of ["the wallet's sealed", "logs"]) {
      const page = await open(
        await chrome.newContext(),
        site.url,
        trialOf(null),
      );
      await press(page, "#new");
      const hit = await damage(page, only);
      await page.reload();
      await page.waitForFunction(
        () =>
          window.ready ||
          /failed$/.test(document.getElementById("result").textContent),
        null,
        { timeout: 60_000 },
      );
      const at = await seen(page);
      const got = await press(page, "#new", 60_000).catch((e) => ({
        thrown: e.message.slice(0, 120),
      }));
      const error =
        got.error ?? (await page.evaluate(() => window.page?.errors?.at(-1)));
      claim(
        `${hit} damaged rows (${only}): STORE_UNREADABLE`,
        error?.code === "STORE_UNREADABLE" || /damaged/.test(at.error),
        {
          at,
          code: error?.code,
          name: error?.name,
          says: error?.message,
          thrown: got.thrown,
        },
      );
      const way = await page.evaluate(async () => {
        const { start, savedPhrase, clearRows } = window.trialPage;
        await window.page?.wallet.close();
        await clearRows();
        return start(await savedPhrase())
          .then(() => window.page.wallet.newAddress())
          .then(
            (a) => `works again, ${a.length} characters`,
            (e) => `${e.code}: ${e.message}`,
          );
      });
      claim("clearRows(), then open again", way.startsWith("works again"), way);
      await page.context().close();
    }
    const page = await open(await chrome.newContext(), site.url, trialOf(null));
    await page.evaluate(
      () =>
        new Promise((ok, no) => {
          const open = indexedDB.open("howl-wallet");
          open.onsuccess = () => {
            const tx = open.result.transaction("keys", "readwrite");
            const keys = tx.objectStore("keys");
            keys.get("phrase").onsuccess = (e) =>
              keys.put(
                { ...e.target.result, sealed: new Uint8Array(40).buffer },
                "phrase",
              );
            tx.oncomplete = () => {
              open.result.close();
              ok();
            };
            tx.onabort = no;
          };
        }),
    );
    const lost = await page.evaluate(async () => {
      const { start, savedPhrase, clearRows, forgetPhrase, newPhrase } =
        window.trialPage;
      const code = (p) =>
        p.then(
          (v) => v ?? "null",
          (e) => e.message,
        );
      await window.page.wallet.close();
      const before = await code(savedPhrase());
      await clearRows();
      const afterClearRows = await code(
        savedPhrase()
          .then((p) => start(p ?? newPhrase()))
          .then(() => "opens"),
      );
      await forgetPhrase();
      const afterForgetPhrase = await code(
        savedPhrase()
          .then((p) => start(p ?? newPhrase()))
          .then(() => "opens"),
      );
      return { before, afterClearRows, afterForgetPhrase };
    });
    claim(
      "a kept phrase that does not open (STORE_UNREADABLE): clearRows(), then open again",
      lost.afterClearRows === "opens",
      lost,
    );
    await page.context().close();
  },
  async offline() {
    const page = await open(await chrome.newContext(), site.url, {
      worker: { rpcUrls: ["http://127.0.0.1:18889", "http://127.0.0.1:18889"] },
    });
    const from = Date.now();
    const got = await press(page, "#refresh");
    say(`both nodes away: ${Date.now() - from} ms`, {
      code: got.error?.code,
      says: got.says,
    });
    await page.context().close();
  },
};

const names = process.argv.slice(2);
try {
  for (const name of names.length ? names : Object.keys(cases)) {
    say(`== ${name}`);
    const from = Date.now();
    try {
      await cases[name]();
    } catch (err) {
      claim(`${name} ran to its end`, false, err.message.slice(0, 400));
    }
    say(`   ${name}: ${Math.round((Date.now() - from) / 1000)} s`);
  }
} finally {
  await chrome.close();
  site.stop();
  await fork.stop();
}
finish();
process.exit(process.exitCode);
