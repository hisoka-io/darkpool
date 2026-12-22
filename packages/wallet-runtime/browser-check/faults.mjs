// What a page's wallet does when things go wrong around it, in headless Chromium: the worker, the browser's storage, the
// two read nodes, the visitor's own browser wallet, and the visitor. Whole journeys run on a local fork (testnet only).
//
// Usage: node faults.mjs <case...|all>. Ports PORT (page), +1 (fork), +2 and +3 (the two read nodes), +4 (a page whose
// files can be held back). Exits 1 while a case is broken.
import { execFileSync } from "node:child_process";
import { createServer } from "node:http";
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { homedir, tmpdir } from "node:os";
import { dirname, extname, join, normalize } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { Wallet } from "ethers";
import { chromium } from "playwright";
import { build } from "vite";
import { fund, rpc, startFork } from "./fork.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const DIST = join(HERE, "dist/faults");
const PORT = Number(process.env.PORT ?? "18870");
const TOKEN = "0x3EDc4CdE13C5A1784E7e2b427094C473210356c8";
const POOL = "0x17621323035148285F78638da2E28312f92D6250";
const usd = (n) => BigInt(n) * 1_000_000n;
const MIME = {
  ".html": "text/html",
  ".js": "text/javascript",
  ".wasm": "application/wasm",
};
const SRS = process.env.SRS_DIR ?? join(homedir(), ".howl-srs");
const POINTS = {
  "/srs/g1_compressed.dat": "bn254_g1_compressed.dat",
  "/srs/g2.dat": "bn254_g2.dat",
};

const broken = [];
const show = (v) =>
  JSON.stringify(v, (_, x) => (typeof x === "bigint" ? `${x}` : x))?.slice(
    0,
    700,
  );
function judge(what, good, got) {
  console.log(`${good ? "held  " : "BROKEN"} ${what}: ${show(got)}`);
  if (!good) broken.push(what);
}
const note = (what, got) => console.log(`info   ${what}: ${show(got)}`);

/** Serves the page; a path that matches one of `held` gets no answer while it is in the list. */
async function serve(port) {
  const held = [];
  const server = createServer((req, res) => {
    const path = new URL(req.url, "http://x").pathname;
    const rule = held.find((h) => h.match.test(path));
    if (rule?.how === "stall") return;
    if (rule?.how === "missing") return void res.writeHead(404).end();
    if (POINTS[path])
      return void res
        .writeHead(200)
        .end(readFileSync(join(SRS, POINTS[path])).subarray(0, 4_194_304));
    try {
      const body = readFileSync(
        join(DIST, path === "/" ? "faults.html" : normalize(path)),
      );
      res.writeHead(200, {
        "Content-Type":
          MIME[extname(path === "/" ? "x.html" : path)] ??
          "application/octet-stream",
        "Cross-Origin-Opener-Policy": "same-origin",
        "Cross-Origin-Embedder-Policy": "require-corp",
      });
      res.end(body);
    } catch {
      res.writeHead(404).end();
    }
  });
  await new Promise((ok) => server.listen(port, "127.0.0.1", ok));
  return {
    url: `http://127.0.0.1:${port}/`,
    held,
    close: () => (server.closeAllConnections(), server.close()),
  };
}

/** A read node in front of the fork that can fail the ways public ones do. */
async function node(port, target) {
  const visitors = new Map();
  /** Each visitor reads under a path of its own, so one can lose its network while the others keep theirs. */
  const self = (id) => {
    if (!visitors.has(id))
      visitors.set(id, {
        url: `http://127.0.0.1:${port}/${id}`,
        mode: "ok",
        behind: 0,
        delay: 0,
      });
    return visitors.get(id);
  };
  const cors = {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Headers": "*",
    "Content-Type": "application/json",
  };
  const server = createServer(async (req, res) => {
    if (req.method === "OPTIONS") return void res.writeHead(204, cors).end();
    let body = "";
    for await (const part of req) body += part;
    const mine = self(req.url.slice(1));
    if (mine.mode === "hang") return;
    if (mine.mode === "refuse") return void req.socket.destroy();
    if (mine.mode === "429") return void res.writeHead(429, cors).end("{}");
    if (mine.delay) await sleep(mine.delay);
    try {
      const said = await (
        await fetch(target, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body,
        })
      ).json();
      if (mine.behind) {
        const asked = [JSON.parse(body)].flat();
        for (const a of [said].flat())
          if (asked.find((q) => q.id === a.id)?.method === "eth_blockNumber")
            a.result = `0x${mine.behind.toString(16)}`;
      }
      res.writeHead(200, cors).end(JSON.stringify(said));
    } catch {
      req.socket.destroy();
    }
  });
  await new Promise((ok) => server.listen(port, "127.0.0.1", ok));
  return {
    of: self,
    close: () => (server.closeAllConnections(), server.close()),
  };
}

const world = { visitors: 0 };

/** One funding at a time: each borrows the token owner's account on the fork and gives it back. */
let funding = Promise.resolve();
const give = (address) => {
  funding = funding.then(() =>
    fund(world.fork.url, address, TOKEN, usd(1_000)),
  );
  return funding;
};

/** A visitor in a browser of their own, with 1,000 hUSD in the browser wallet when `funded`. */
async function visitor({
  funded = false,
  site = world.site,
  context,
  phrase,
  open = true,
  worker = {},
} = {}) {
  const own = context ?? (await world.browser.newContext());
  const page = await own.newPage();
  const nodes = (world.nodes ?? []).map((n) => n.of(String(world.visitors)));
  world.visitors++;
  const errors = [];
  page.on("pageerror", (e) => errors.push(e.message));
  await page.exposeFunction("nodes", (mode) => {
    for (const n of nodes) n.mode = mode;
  });
  const address = funded ? Wallet.createRandom().address : undefined;
  if (funded) {
    await give(address);
    await rpc(world.fork.url, "anvil_impersonateAccount", [address]);
  }
  const options = {
    ...(phrase ? { phrase } : {}),
    ...(funded ? { account: address, node: world.fork.url } : {}),
    worker: {
      ...(world.nodes ? { rpcUrls: nodes.map((n) => n.url) } : {}),
      ...worker,
    },
  };
  const me = {
    context: own,
    page,
    nodes,
    errors,
    address,
    options,
    call: (...a) => page.evaluate((a) => window.page.call(...a), a),
    within: (...a) => page.evaluate((a) => window.page.within(...a), a),
    set: (values) =>
      page.evaluate(
        (v) => void Object.assign(window.page.extension, v),
        values,
      ),
    outage: (o) => page.evaluate((o) => void (window.page.outage = o), o),
    told: () => page.evaluate(() => window.page.told),
    open: ({ ms = 45_000, ...more } = {}) =>
      page.evaluate(
        ([ms, o]) => window.page.opens(ms, o),
        [ms, { ...options, ...more }],
      ),
    async load(more) {
      await page.goto(site.url);
      await page.waitForFunction(() => window.ready === true);
      return open ? me.open(more) : null;
    },
    async reload() {
      await page.reload();
      await page.waitForFunction(() => window.ready === true);
      return me.open();
    },
    at: (step, action) =>
      page.waitForFunction(
        ([s, a]) =>
          window.page.told.some((t) => t.step === s && (!a || t.action === a)),
        [step, action],
        { timeout: 120_000 },
      ),
    /** Asks `pending()` as HANDOVER.md says, until nothing waits. */
    async settle(ms = 60_000) {
      const until = Date.now() + ms;
      for (;;) {
        const r = await me.call("pending");
        if (r.ok && r.value?.status !== "waiting")
          return r.value?.status ?? null;
        if (Date.now() > until) return r.value ?? r;
        await sleep(2_000);
      }
    },
    async holds() {
      const r = await me.call("balance");
      return r.ok ? r.value.tokens.find((t) => t.symbol === "hUSD").total : r;
    },
    close: () => own.close(),
  };
  const opened = await me.load();
  if (open && !opened.ok) throw new Error(`open: ${show(opened)}`);
  return me;
}

const ended = (r) => !r.hung;

/** Runs `work` over `items`, `n` at a time: each visitor proves on threads of its own. */
async function inBatches(items, n, work) {
  for (let i = 0; i < items.length; i += n)
    await Promise.all(items.slice(i, i + n).map(work));
}
const brief = (r) =>
  r.hung
    ? { hung: true, ms: r.ms }
    : {
        ok: r.ok,
        code: r.code,
        ms: r.ms,
        ...(r.ok ? {} : { message: r.message.slice(0, 200) }),
      };

const CASES = {
  // ---- no chain ----
  async worker() {
    const site = world.heldSite;
    site.held.push({ match: /faults\.worker/, how: "missing" });
    const v = await visitor({ site, open: false });
    const gone = await v.open();
    judge(
      "the worker's script is missing: opening ends",
      gone.code === "CONFIG",
      brief(gone),
    );
    const early = await v.open({ early: 1_000, ms: 90_000 });
    judge(
      "the same, for a worker made a second before the wallet opens in it",
      ended(early),
      brief(early),
    );
    site.held[0].how = "stall";
    const slow = await v.open({ ms: 90_000 });
    judge(
      "the worker's script never arrives: opening ends",
      ended(slow),
      brief(slow),
    );
    site.held.length = 0;
    await v.close();

    const w = await visitor();
    await w.page.evaluate(() => window.page.worker.postMessage("throw"));
    await sleep(500);
    const after = await w.within(5_000, "newAddress");
    judge(
      "an uncaught error in the worker: the next call says so",
      after.code === "CONFIG",
      brief(after),
    );
    note("close() after it", brief(await w.within(5_000, "close")));
    const again = await w.open();
    judge(
      "a new worker on the same page then opens the wallet",
      again.ok,
      brief(again),
    );
    await w.close();

    for (const how of ["vanish", "spin"]) {
      const g = await visitor();
      await g.page.evaluate((h) => window.page.worker.postMessage(h), how);
      await sleep(300);
      const [call, close] = await Promise.all([
        g.within(60_000, "balance"),
        g.within(60_000, "close"),
      ]);
      judge(
        `a worker that ${how === "spin" ? "never yields" : "is gone without an error"}: a call ends`,
        ended(call),
        brief(call),
      );
      judge(`and close() ends`, ended(close), brief(close));
      await g.close();
    }
  },

  async twice() {
    const v = await visitor({ open: false });
    const both = await v.page.evaluate(async (o) => {
      const first = await window.page.open(o);
      const second = await window.page.open({ ...o, reuse: true });
      const wallet = await window.page.within(10_000, "close");
      return { first, second, wallet };
    }, v.options);
    note("opened twice in one worker, one after the other", [
      brief(both.first),
      brief(both.second),
    ]);
    judge(
      "the wallet that opened first still answers",
      ended(both.wallet),
      brief(both.wallet),
    );
    await v.close();
  },

  async blocked() {
    const profile = mkdtempSync(join(tmpdir(), "howl-faults-"));
    mkdirSync(join(profile, "Default"));
    writeFileSync(
      join(profile, "Default/Preferences"),
      JSON.stringify({
        profile: {
          default_content_setting_values: { cookies: 2 },
          block_third_party_cookies: true,
        },
      }),
    );
    const context = await chromium.launchPersistentContext(profile, {
      headless: true,
      channel: "chromium",
    });
    try {
      const v = await visitor({ context, open: false });
      const r = await v.page.evaluate(async (o) => {
        const cookies = navigator.cookieEnabled;
        const phrase = await Promise.race([
          window.page.phrase().then(
            (p) => ({ ok: true, p }),
            (e) => ({ ok: false, code: e.code ?? null, message: e.message }),
          ),
          new Promise((go) => setTimeout(() => go({ hung: true }), 10_000)),
        ]);
        const open = await Promise.race([
          window.page.open({
            ...o,
            phrase:
              "legal winner thank year wave sausage worth useful legal winner thank yellow",
          }),
          new Promise((go) =>
            setTimeout(() => go({ hung: true, ms: 10_000 }), 10_000),
          ),
        ]);
        return { cookies, phrase, open };
      }, v.options);
      note("site data blocked: cookies on, savedPhrase()", [
        r.cookies,
        r.phrase,
      ]);
      judge(
        "site data blocked: opening ends in an error",
        ended(r.open) && !r.open.ok,
        brief(r.open),
      );
    } finally {
      await context.close();
      rmSync(profile, { recursive: true, force: true });
    }
  },

  // ---- reads ----
  async addresses() {
    const v = await visitor();
    const [a, b] = await v.page.evaluate(() =>
      Promise.all([
        window.page.call("newAddress"),
        window.page.call("newAddress"),
      ]),
    );
    judge("two addresses asked for at once differ", a.value !== b.value, [
      a.value?.slice(0, 24),
      b.value?.slice(0, 24),
    ]);
    const phrase = await v.page.evaluate(() => window.page.phrase());
    const here = await v.call("newAddress");
    const other = await visitor({ phrase });
    const there = await other.call("newAddress");
    note(
      "the same phrase in another browser gives an address this one gave out",
      [a.value, here.value].includes(there.value),
    );
    await other.close();
    await v.close();
  },

  async rows() {
    const v = await visitor({
      site: world.heldSite,
      worker: { rows: "/rows.json" },
    });
    world.heldSite.held.push({ match: /rows\.json/, how: "stall" });
    const r = await v.within(60_000, "balance");
    judge(
      "the file of older rows never arrives: a balance ends",
      ended(r),
      brief(r),
    );
    world.heldSite.held.length = 0;
    await v.close();
  },

  async nodes() {
    await Promise.all(
      ["refuse", "hang", "429", "slow"].flatMap((mode) =>
        [2, 1].map(async (count) => {
          const v = await visitor();
          for (const n of v.nodes.slice(0, count))
            Object.assign(n, mode === "slow" ? { delay: 5_000 } : { mode });
          const r = await v.within(170_000, "balance");
          const which = count === 2 ? "both nodes" : "the first node alone";
          if (count === 2)
            judge(`${which} ${mode}: a balance ends`, ended(r), brief(r));
          else
            judge(
              `${which} ${mode}: a balance answers`,
              r.ok === true,
              brief(r),
            );
          await v.close();
        }),
      ),
    );
  },

  async cleared() {
    const v = await visitor({ funded: true });
    const cdp = await v.context.newCDPSession(v.page);
    await cdp.send("Storage.clearDataForOrigin", {
      origin: world.site.url.slice(0, -1),
      storageTypes: "all",
    });
    const r = await v.within(60_000, "balance");
    judge("site data cleared while open: a call ends", ended(r), brief(r));
    note(
      "a shield then",
      brief(await v.within(60_000, "shield", "hUSD", usd(1))),
    );
    note(
      "the kept phrase after it",
      await v.page.evaluate(() => window.page.phrase().catch((e) => e.message)),
    );
    await v.close();
  },

  async disk() {
    const v = await visitor({ worker: { fullDisk: 200 } });
    const r = await v.within(60_000, "balance");
    judge(
      "no room for the pool's older rows: a balance still answers",
      r.ok === true,
      brief(r),
    );
    await v.close();
  },

  /** The browser's own quota, with nothing planted in the page. It looks at the room left again after 30 s. */
  async quota() {
    const origin = world.site.url.slice(0, -1);
    const full = await visitor({ open: false });
    const cdp = await full.context.newCDPSession(full.page);
    await cdp.send("Storage.overrideQuotaForOrigin", { origin, quotaSize: 1 });
    const r = await full.open();
    judge("a browser with no room at all: opening ends", ended(r), brief(r));
    await full.close();
    const v = await visitor({ funded: true });
    const own = await v.context.newCDPSession(v.page);
    await own.send("Storage.overrideQuotaForOrigin", { origin, quotaSize: 1 });
    await sleep(35_000);
    const read = await v.within(60_000, "balance");
    judge(
      "no room left after opening: a balance still answers",
      read.ok === true,
      brief(read),
    );
    const send = await v.within(120_000, "shield", "hUSD", usd(10));
    note("and a shield", [brief(send), await v.holds()]);
    await v.close();
  },

  // ---- sends ----
  async plain() {
    const v = await visitor({ funded: true });
    const s = await v.call("shield", "hUSD", usd(100));
    const p = s.ok
      ? await v.call("pay", "hUSD", usd(30), (await v.call("newAddress")).value)
      : null;
    judge("shield and pay over the extension", s.ok && p?.ok === true, [
      brief(s),
      p && brief(p),
    ]);
    judge(
      "the balance is whole",
      (await v.holds()) === usd(100),
      await v.holds(),
    );
    const out = await v.call("cashOut", "hUSD", usd(10), TOKEN);
    judge(
      "a cash out to a contract is told as BAD_INPUT, as the wallet's own table says",
      out.code === "BAD_INPUT",
      brief(out),
    );
    note("page errors", v.errors);
    await v.close();
  },

  async laggard() {
    const v = await visitor({ funded: true });
    const before = Number(await rpc(world.fork.url, "eth_blockNumber"));
    const s = await v.call("shield", "hUSD", usd(5));
    v.nodes[0].behind = before;
    const r = await v.within(200_000, "balance");
    judge(
      "the first node stands still and the spare is fine: a balance answers",
      r.ok === true,
      brief(r),
    );
    note("the shield before it", brief(s));
    await v.close();
  },

  /** Every call here should end by itself; they run side by side, longer than the wallet's own 180 s receipt limit. */
  async stuck() {
    const LONG = 420_000;
    const run = async (what, options, set, more) => {
      const v = await visitor({ funded: true, ...options });
      await v.set(set);
      const r = await v.within(LONG, "shield", "hUSD", usd(10));
      judge(what, ended(r), brief(r));
      await more?.(v, r);
      await v.close();
    };
    const moved = {
      eth_chainId: { answer: "0x1" },
      eth_getTransactionByHash: { answer: null },
      eth_getTransactionReceipt: { answer: null },
    };
    world.heldSite.held.push({ match: /acvm_js_bg/, how: "stall" });
    await Promise.all([
      run(
        "the visitor's extension moves to another network right after signing: the shield ends",
        {},
        { afterSend: { to: POOL, faults: moved } },
        async (v) => {
          await v.set({ faults: {} });
          note("back on Sepolia: pending(), then the balance", [
            await v.settle(),
            await v.holds(),
          ]);
          note(
            "a new shield on the same page",
            brief(await v.within(30_000, "shield", "hUSD", usd(10))),
          );
        },
      ),
      run(
        "the extension stops answering after the approval: the shield ends",
        {},
        { afterSend: { to: TOKEN, faults: { all: "hang" } } },
        async (v) => {
          await v.set({ faults: {} });
          note(
            "once it answers again, a new shield",
            brief(await v.within(30_000, "shield", "hUSD", usd(10))),
          );
          note("and the balance", brief(await v.within(30_000, "balance")));
        },
      ),
      run(
        "one of noir's two WASM files never arrives: the shield ends",
        { site: world.heldSite },
        {},
      ),
      (async () => {
        const v = await visitor({
          funded: true,
          worker: { relayer: "silent" },
        });
        await v.call("shield", "hUSD", usd(10));
        await rpc(world.fork.url, "eth_blockNumber");
        const r = await v.within(
          LONG,
          "cashOut",
          "hUSD",
          usd(1),
          Wallet.createRandom().address,
        );
        judge(
          "a relayer that never answers: the cash out ends",
          ended(r),
          brief(r),
        );
        await v.close();
      })(),
    ]);
    world.heldSite.held.length = 0;
  },

  async refused() {
    const v = await visitor({ funded: true });
    await v.set({
      afterSend: {
        to: TOKEN,
        faults: {
          eth_sendTransaction: {
            code: 4100,
            message:
              "The requested account and/or method has not been authorized by the user.",
          },
        },
      },
    });
    const r = await v.call("shield", "hUSD", usd(10));
    await v.set({ faults: {} });
    const next = await v.call("shield", "hUSD", usd(10));
    judge(
      "the visitor disconnects before the deposit is signed (4100): nothing was sent, and the next shield runs",
      next.ok === true,
      [brief(r), brief(next)],
    );
    note("pending()", (await v.call("pending")).value);
    await v.close();
  },

  async order() {
    const v = await visitor({ funded: true });
    await v.page.evaluate(() => {
      window.poll = setInterval(() => void window.page.call("balance"), 700);
    });
    await v.call("shield", "hUSD", usd(10));
    await v.page.evaluate(() => clearInterval(window.poll));
    const steps = (await v.told()).map((t) => t.step);
    const last = steps.lastIndexOf("proving");
    note(
      "progress of one shield while the page also asks for the balance",
      steps.join(" "),
    );
    judge(
      "no step of another call among the shield's",
      !steps.slice(last).includes("reading"),
      steps.slice(last),
    );
    await v.close();
  },

  async reloads() {
    const one = async ([name, step, hold]) => {
      const v = await visitor({ funded: true });
      if (hold) {
        await v.set({ prompt: "accept", afterSend: null });
        void v.page.evaluate(() => {
          const e = window.page.extension;
          const ask = e.request;
          e.request = (r) => {
            if (
              r.method === "eth_sendTransaction" &&
              !r.params[0].data.startsWith("0x095ea7b3")
            )
              e.prompt = "hold";
            return ask(r);
          };
        });
      }
      void v.call("shield", "hUSD", usd(10)).catch(() => undefined);
      await v.at(step, step === "reading" ? undefined : "deposit");
      if (hold) await sleep(4_000);
      const opened = await v.reload();
      const now = await v.settle(40_000);
      const had = await v.holds();
      const next = await v.within(60_000, "shield", "hUSD", usd(1));
      judge(
        `reload ${name}: the wallet opens, knows, and can go on`,
        opened.ok && next.ok === true,
        { opened: brief(opened), pending: now, holds: had, next: brief(next) },
      );
      if (!next.ok) {
        const out = await v.within(60_000, "sendPending");
        note("sendPending() is the way out", [brief(out), await v.holds()]);
      }
      await v.close();
    };
    await inBatches(
      [
        ["while it reads", "reading", false],
        ["in the middle of the proof", "proving", false],
        ["with the wallet's window open", "sending", true],
        ["once it is signed", "sending", false],
      ],
      2,
      one,
    );
  },

  async outages() {
    const one = async (how, [name, at]) => {
      const v = await visitor({ funded: true });
      await v.outage({ ...at, how, ms: 30_000 });
      const r = await v.within(250_000, "shield", "hUSD", usd(10));
      await sleep(1_000);
      while (
        (await v.page.evaluate(
          () => Object.keys(window.page.extension.faults).length,
        )) > 0
      )
        await sleep(1_000);
      const pending = await v.settle();
      const holds = await v.holds();
      const next = await v.within(200_000, "shield", "hUSD", usd(10));
      const total = await v.holds();
      judge(
        `30 s without a network (${how}) while ${name}: it ends within 60 s, and the wallet goes on`,
        ended(r) &&
          r.ms < 60_000 &&
          (next.ok || next.code === "EARLIER_LANDED"),
        {
          shield: brief(r),
          pending,
          holds,
          next: brief(next),
          total,
        },
      );
      await v.close();
    };
    await inBatches(
      ["refuse", "hang"].flatMap((how) =>
        [
          ["reading", { step: "reading" }],
          ["approving, once it is signed", { step: "approving", after: 250 }],
          ["proving", { step: "proving" }],
          ["sending", { step: "sending" }],
          ["confirming", { step: "sending", after: 900 }],
        ].map((at) => [how, at]),
      ),
      3,
      ([how, at]) => one(how, at),
    );
  },

  async memory() {
    const v = await visitor({ funded: true });
    const pid = world.pid;
    const used = async () => {
      const js = await v.page.evaluate(
        async () => (await performance.measureUserAgentSpecificMemory()).bytes,
      );
      return {
        pageMB: Math.round(js / 1e6),
        processMB: Math.round(rss(pid) / 1e3),
      };
    };
    note("opened", await used());
    note("shield", brief(await v.call("shield", "hUSD", usd(100))));
    note("after the first proof", await used());
    const to = (await v.call("newAddress")).value;
    const times = [];
    for (let i = 1; i <= 10; i++) {
      const p = await v.call("pay", "hUSD", usd(1), to);
      if (!p.ok) note(`payment ${i}`, brief(p));
      times.push(p.ms);
      if (i % 5 === 0) note(`after ${i} payments`, await used());
    }
    note("payment times", times);
    judge(
      "the balance is whole",
      (await v.holds()) === usd(100),
      await v.holds(),
    );
    await v.close();
  },

  async asleep() {
    for (const [name, step, ms] of [
      ["in the middle of a proof", "proving", 100_000],
      ["while it confirms", "sending", 40_000],
    ]) {
      const v = await visitor({ funded: true });
      const running = v.within(280_000, "shield", "hUSD", usd(10));
      await v.at(step, "deposit");
      const all = tree(world.pid);
      signal(all, "STOP");
      await sleep(ms);
      signal(all, "CONT");
      const r = await running;
      const pending = await v.settle();
      const next = await v.within(120_000, "shield", "hUSD", usd(10));
      judge(
        `${ms / 1000} s of sleep ${name}: it ends, and the wallet goes on`,
        ended(r) && (next.ok || next.code === "EARLIER_LANDED"),
        {
          shield: brief(r),
          pending,
          next: brief(next),
          holds: await v.holds(),
        },
      );
      await v.close();
    }
  },

  async history() {
    const v = await visitor({ funded: true });
    void v.call("shield", "hUSD", usd(10)).catch(() => undefined);
    await v.at("proving", "deposit");
    await v.page.goto("about:blank");
    const other = await visitor({ context: v.context, open: false });
    note(
      "another tab opens the wallet the first one left",
      brief(await other.open()),
    );
    await other.page.close();
    await v.page.goBack();
    await v.page.waitForFunction(() => window.ready === true);
    const alive = await v.page.evaluate(() => window.page.wallet !== null);
    note("the page came back with its old wallet", alive);
    const r = alive ? await v.within(60_000, "balance") : await v.open();
    judge(
      "back to the page in the middle of a shield: it answers or opens",
      r.ok === true,
      brief(r),
    );
    note("pending, balance", [await v.settle(), await v.holds()]);
    await v.close();
  },
};
const CHAINLESS = new Set(["worker", "twice", "blocked"]);

function tree(pid) {
  const kids = execFileSync("ps", ["-e", "-o", "pid=,ppid="], {
    encoding: "utf8",
  })
    .trim()
    .split("\n")
    .map((l) => l.trim().split(/\s+/).map(Number));
  const all = [pid];
  for (let i = 0; i < all.length; i++)
    for (const [p, parent] of kids) if (parent === all[i]) all.push(p);
  return all;
}
const signal = (pids, name) => {
  for (const p of pids)
    try {
      process.kill(p, `SIG${name}`);
    } catch {
      // gone meanwhile
    }
};
const rss = (pid) =>
  execFileSync("ps", ["-o", "rss=", "-p", tree(pid).join(",")], {
    encoding: "utf8",
  })
    .trim()
    .split("\n")
    .reduce((s, n) => s + Number(n), 0);

const asked = process.argv.slice(2);
const names = asked[0] === "all" ? Object.keys(CASES) : asked;
if (names.length === 0 || names.some((n) => !CASES[n])) {
  console.error(`usage: node faults.mjs all | ${Object.keys(CASES).join(" ")}`);
  process.exit(2);
}
if (process.env.SKIP_BUILD !== "1")
  await build({
    root: HERE,
    configFile: join(HERE, "faults.vite.config.js"),
    logLevel: "warn",
  });

const started = Date.now();
const server = await chromium.launchServer({
  headless: true,
  channel: "chromium",
  ignoreDefaultArgs: ["--disable-back-forward-cache"],
});
world.pid = server.process().pid;
world.browser = await chromium.connect(server.wsEndpoint());
world.site = await serve(PORT);
world.heldSite = await serve(PORT + 4);
try {
  if (names.some((n) => !CHAINLESS.has(n))) {
    world.fork = await startFork({ port: PORT + 1 });
    world.nodes = [
      await node(PORT + 2, world.fork.url),
      await node(PORT + 3, world.fork.url),
    ];
    note("fork at block", world.fork.latest);
    const begun = Date.now();
    world.watch = setInterval(() => {
      rpc(world.fork.url, "eth_blockNumber").then(
        () => undefined,
        (err) => {
          console.log(
            `info   the fork stopped answering ${Math.round((Date.now() - begun) / 1000)} s in: ${err.message}`,
          );
          clearInterval(world.watch);
        },
      );
    }, 5_000);
  }
  for (const n of names) {
    const from = Date.now();
    console.log(`-- ${n}`);
    try {
      let timer;
      const late = new Promise((_, no) => {
        timer = setTimeout(
          () => no(new Error("the case itself took over 8 minutes")),
          480_000,
        );
      });
      await Promise.race([CASES[n](), late]).finally(() => clearTimeout(timer));
    } catch (err) {
      judge(
        `${n} ran to its end`,
        false,
        String(err?.stack ?? err).slice(0, 600),
      );
    }
    world.heldSite.held.length = 0;
    console.log(`   ${n}: ${((Date.now() - from) / 1000).toFixed(0)} s`);
  }
} finally {
  clearInterval(world.watch);
  await world.browser.close();
  await server.close();
  world.site.close();
  world.heldSite.close();
  for (const n of world.nodes ?? []) n.close();
  await world.fork?.stop();
}
console.log(
  `${broken.length} broken in ${((Date.now() - started) / 1000).toFixed(0)} s${broken.map((b) => `\n  ${b}`).join("")}`,
);
process.exit(broken.length > 0 ? 1 : 0);
