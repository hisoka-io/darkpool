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
import { fileURLToPath, pathToFileURL } from "node:url";
import { createRequire } from "node:module";
import { gzipSync } from "node:zlib";
import { Wallet } from "ethers";
import { chromium } from "playwright";
import { build } from "vite";
import { fund, read, rpc, startFork } from "./fork.mjs";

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
async function serve(port, bytesPerSecond = 0) {
  const held = [];
  let sent = 0;
  // One line for every file, as a visitor's own is.
  let line = Promise.resolve();
  const SLICE = 4_096;
  const slowly = (res, body) => {
    let at = 0;
    const next = async () => {
      while (at < body.length && !res.destroyed) {
        const part = body.subarray(at, at + SLICE);
        at += part.length;
        line = line.then(() => sleep((1_000 * part.length) / bytesPerSecond));
        await line;
        sent += part.length;
        res.write(part);
      }
      res.end();
    };
    void next();
  };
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
        ...(bytesPerSecond && path !== "/"
          ? {
              "Content-Encoding": "gzip",
              "Cache-Control": "public, max-age=31536000, immutable",
            }
          : {}),
      });
      if (bytesPerSecond) slowly(res, path === "/" ? body : zipped(path, body));
      else res.end(body);
    } catch {
      res.writeHead(404).end();
    }
  });
  await new Promise((ok) => server.listen(port, "127.0.0.1", ok));
  return {
    url: `http://127.0.0.1:${port}/`,
    held,
    sent: () => sent,
    close: () => (server.closeAllConnections(), server.close()),
  };
}

const zips = new Map();
const zipped = (path, body) => {
  if (!zips.has(path)) zips.set(path, gzipSync(body));
  return zips.get(path);
};

/** The pool in memory behind a port, as a read node. */
async function simNode(port, chain) {
  const headers = {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Headers": "*",
    "Content-Type": "application/json",
  };
  const server = createServer(async (req, res) => {
    if (req.method === "OPTIONS") return void res.writeHead(204, headers).end();
    let body = "";
    for await (const part of req) body += part;
    const asked = JSON.parse(body);
    const answer = async (q) => {
      try {
        return {
          jsonrpc: "2.0",
          id: q.id,
          result: await chain.rpc(q.method, q.params),
        };
      } catch (err) {
        return {
          jsonrpc: "2.0",
          id: q.id,
          error: { code: 3, message: err.message, data: err.data },
        };
      }
    };
    const said = Array.isArray(asked)
      ? await Promise.all(asked.map(answer))
      : await answer(asked);
    res.writeHead(200, headers).end(JSON.stringify(said));
  });
  await new Promise((ok) => server.listen(port, "127.0.0.1", ok));
  return {
    url: `http://127.0.0.1:${port}/`,
    close: () => (server.closeAllConnections(), server.close()),
  };
}

/** Slows a browser's pages and workers down, and times a fixed loop in the worker to show by how much. DevTools' own
 *  throttle is for pages alone, so the process runs `1 / rate` of the time instead. */
async function devtools(port, pid) {
  const need = createRequire(
    createRequire(join(HERE, "../package.json")).resolve("ethers"),
  );
  const { WebSocket } = need("ws");
  const { webSocketDebuggerUrl } = await (
    await fetch(`http://127.0.0.1:${port}/json/version`)
  ).json();
  const ws = new WebSocket(webSocketDebuggerUrl);
  await new Promise((ok, no) => ws.once("open", ok).once("error", no));
  const open = new Map();
  let id = 0;
  let duty;
  ws.on("message", (text) => {
    const m = JSON.parse(text);
    if (m.id === undefined) return;
    open.get(m.id)?.(m);
    open.delete(m.id);
  });
  const ask = (method, params = {}, sessionId) =>
    new Promise((ok, no) => {
      open.set(++id, (m) =>
        m.error ? no(new Error(`${method}: ${m.error.message}`)) : ok(m.result),
      );
      ws.send(
        JSON.stringify({ id, method, params, ...(sessionId && { sessionId }) }),
      );
    });
  const LOOP = `(() => { const t = performance.now(); let x = 1;
    for (let i = 0; i < 1e8; i++) x = (x * 31 + i) | 0;
    return Math.round(performance.now() - t) + (x === 7 ? 1 : 0); })()`;
  return {
    async throttleWorkers(rate) {
      const { targetInfos } = await ask("Target.getTargets", {
        filter: [{ type: "worker", exclude: false }, { exclude: false }],
      });
      const workers = targetInfos.filter(
        (t) => t.type === "worker" && t.url.includes("faults.worker"),
      );
      if (workers.length !== 1)
        throw new Error(`workers: ${JSON.stringify(targetInfos)}`);
      const { sessionId } = await ask("Target.attachToTarget", {
        targetId: workers[0].targetId,
        flatten: true,
      });
      const time = async () =>
        (await ask("Runtime.evaluate", { expression: LOOP }, sessionId)).result
          .value;
      const before = await time();
      clearInterval(duty);
      if (rate > 1) {
        const ON = 20;
        const pids = renderers(pid);
        duty = setInterval(() => {
          signal(pids, "CONT");
          setTimeout(() => signal(pids, "STOP"), ON);
        }, ON * rate);
      }
      const after = await time();
      return { before, after };
    },
    full() {
      clearInterval(duty);
      duty = undefined;
      setTimeout(() => signal(renderers(pid), "CONT"), 50);
      return sleep(100);
    },
    close: () => (clearInterval(duty), ws.close()),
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
        trail: 0,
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
      if (mine.behind || mine.trail) {
        const asked = [JSON.parse(body)].flat();
        for (const a of [said].flat())
          if (asked.find((q) => q.id === a.id)?.method === "eth_blockNumber")
            a.result = `0x${(mine.behind || Number(a.result) - mine.trail).toString(16)}`;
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

/** What a public account holds of the token on the fork. */
const purse = (address) => read(world.fork.url, TOKEN, "balanceOf", [address]);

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
        ...(r.ok
          ? {}
          : {
              message: r.message.slice(0, 200),
              ...(r.sentence ? {} : { sentence: r.sentence }),
            }),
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

  /** MetaMask moved to another network in the moment between the gas estimate and the request to sign. */
  async wrongChain() {
    const v = await visitor({ funded: true });
    await v.set({
      afterSend: {
        to: TOKEN,
        faults: {
          eth_sendTransaction: {
            code: -32602,
            message:
              "Invalid transaction params: chainId must match the network client, got: 0xaa36a7, expected: 0x1",
          },
        },
      },
    });
    const r = await v.call("shield", "hUSD", usd(10));
    await v.set({ faults: {} });
    const next = await v.call("shield", "hUSD", usd(10));
    judge(
      "the account refuses the request for its chain id (-32602): nothing was sent, and the next shield runs",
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
  // ---- the visitor's account changes under the wallet ----
  async switches() {
    const steps = ["reading", "approving", "proving", "sending", "confirming"];
    const changes = ["account", "accountGone", "disconnect", "network"];
    const only = process.env.ONLY?.split(",");
    await inBatches(
      changes
        .flatMap((run) => steps.map((step) => [run, step]))
        .filter(([run]) => !only || only.includes(run)),
      5,
      async ([run, step]) => {
        const v = await visitor({ funded: true });
        const spare = Wallet.createRandom().address;
        await give(spare);
        await rpc(world.fork.url, "anvil_impersonateAccount", [spare]);
        await v.page.evaluate(
          ([spare, change]) => {
            window.page.spare = spare;
            window.page.change = change;
          },
          [spare, { step, run }],
        );
        const r = await v.within(400_000, "shield", "hUSD", usd(10));
        await sleep(500);
        await v.set({ elsewhere: false });
        const pending = await v.settle(30_000);
        const holds = await v.holds();
        const [a, b] = [await purse(v.address), await purse(spare)];
        if (run === "disconnect")
          await v.page.evaluate((a) => window.page.connects(a), v.address);
        const next = await v.within(120_000, "shield", "hUSD", usd(10));
        const spent = usd(2_000) - a - b;
        judge(
          `${run} changes at ${step}: the shield ends, is told right, and the next one runs`,
          ended(r) &&
            holds === spent &&
            (r.ok || pending === "landed" ? holds === usd(10) : holds === 0n) &&
            next.ok === true,
          {
            shield: brief(r),
            pending,
            holds,
            paidByA: usd(1_000) - a,
            paidByB: usd(1_000) - b,
            next: brief(next),
          },
        );
        await v.close();
      },
    );
  },

  async connects() {
    const v = await visitor({ funded: true });
    const b = Wallet.createRandom().address;
    const said = await v.page.evaluate(
      async ([a, b]) => {
        const { wallet, signerOf } = window.page;
        const [A, B] = [await signerOf(a), await signerOf(b)];
        const slow = {
          provider: A.provider,
          getAddress: async () => {
            await new Promise((go) => setTimeout(go, 300));
            return a;
          },
          sendTransaction: (tx) => A.sendTransaction(tx),
        };
        await Promise.all([wallet.connect(A), wallet.connect(null)]);
        const afterNull = wallet.account;
        await wallet.connect(null);
        await Promise.all([wallet.connect(slow), wallet.connect(B)]);
        const last = wallet.account;
        await wallet.connect(null);
        return { afterNull, last };
      },
      [v.address, b],
    );
    judge(
      "connect(A) and connect(null) at once leave no account connected",
      said.afterNull === null,
      said,
    );
    judge("connect(A) and connect(B) at once leave B", said.last === b, said);
    await v.close();
  },

  /** The visitor's browser wallet never answers one single request for its network, and answers everything after it. */
  async oneLost() {
    await Promise.all(
      [
        ["the first request of a shield", 0],
        ["one after the approval", 1],
      ].map(async ([when, later]) => {
        const v = await visitor({ funded: true });
        const lose = { eth_chainId: 1 };
        await v.set(
          later
            ? {
                afterSend: { to: TOKEN, faults: {} },
              }
            : { lose },
        );
        if (later) {
          void v.at("approving").then(() => v.set({ lose }));
        }
        const first = await v.within(420_000, "shield", "hUSD", usd(10));
        const more = [];
        for (let i = 0; i < 3; i++)
          more.push(brief(await v.within(120_000, "shield", "hUSD", usd(10))));
        judge(
          `one lost answer to eth_chainId (${when}): a later shield runs`,
          more.some((r) => r.ok),
          [brief(first), ...more],
        );
        await v.page.evaluate((a) => window.page.connects(a), v.address);
        note(
          "after connect() again",
          brief(await v.within(120_000, "shield", "hUSD", usd(10))),
        );
        await v.close();
      }),
    );
  },

  // ---- MetaMask's window outlives the page ----
  async windows() {
    const holdDeposit = { prompt: POOL.toLowerCase() };
    const confirmOld = async (tx) => {
      const hash = await rpc(world.fork.url, "eth_sendTransaction", [tx]);
      for (;;) {
        const r = await rpc(world.fork.url, "eth_getTransactionReceipt", [
          hash,
        ]);
        if (r !== null) return r.status === "0x1" ? "landed" : "reverted";
        await sleep(200);
      }
    };
    const windowOpen = async (v, amount) => {
      await v.set(holdDeposit);
      void v.call("shield", "hUSD", usd(amount)).catch(() => undefined);
      await v.page.waitForFunction(
        () => window.page.extension.held.length > 0,
        undefined,
        { timeout: 120_000 },
      );
      return v.page.evaluate(() => window.page.extension.held[0]);
    };
    const paid = async (v) => usd(1_000) - (await purse(v.address));

    const cases = {
      async sendPendingThenOld() {
        const v = await visitor({ funded: true });
        const old = await windowOpen(v, 10);
        await v.reload();
        const again = await v.within(120_000, "sendPending");
        const late = await confirmOld(old);
        judge(
          "window open, reload, sendPending, then the old window confirmed: 10 shielded once",
          (await paid(v)) === usd(10) && (await v.holds()) === usd(10),
          {
            again: brief(again),
            late,
            paid: await paid(v),
            holds: await v.holds(),
          },
        );
        await v.close();
      },
      async oldThenSendPendingWindow() {
        const v = await visitor({ funded: true });
        const old = await windowOpen(v, 10);
        await v.reload();
        await v.set(holdDeposit);
        const again = v.within(120_000, "sendPending");
        await v.page.waitForFunction(
          () => window.page.extension.held.length > 0,
        );
        const first = await confirmOld(old);
        const beside = await v.settle(20_000);
        await v.page.evaluate(() => window.page.extension.release());
        const r = await again;
        judge(
          "both windows confirmed, the old one first: 10 shielded once",
          (await paid(v)) === usd(10) && (await v.holds()) === usd(10),
          {
            first,
            pending: beside,
            sendPending: brief(r),
            paid: await paid(v),
            holds: await v.holds(),
          },
        );
        await v.close();
      },
      async oldAfterNextApproval() {
        const v = await visitor({ funded: true });
        const old = await windowOpen(v, 10);
        await v.reload();
        const again = await v.within(120_000, "sendPending");
        await v.set(holdDeposit);
        const next = v.within(200_000, "shield", "hUSD", usd(50));
        await v.page.waitForFunction(
          () => window.page.extension.held.length > 0,
          undefined,
          { timeout: 120_000 },
        );
        const late = await confirmOld(old);
        await v.page.evaluate(() => {
          window.page.extension.prompt = "accept";
          window.page.extension.release();
        });
        const r = await next;
        const pending = await v.settle(20_000);
        const once = await paid(v);
        const retried = await v.within(120_000, "shield", "hUSD", usd(50));
        judge(
          "the old window confirmed after the next shield's approval: 10 and 50 shielded",
          (await paid(v)) === usd(60),
          {
            again: brief(again),
            late,
            next: brief(r),
            pending,
            paidThen: once,
            retried: brief(retried),
            paid: await paid(v),
            holds: await v.holds(),
          },
        );
        await v.close();
      },
      async leftoverApproval() {
        const v = await visitor({ funded: true });
        await v.set({
          afterSend: {
            to: TOKEN,
            faults: {
              eth_sendTransaction: { code: 4001, message: "User denied" },
            },
          },
        });
        const declined = await v.within(120_000, "shield", "hUSD", usd(100));
        await v.set({ faults: {} });
        const old = await windowOpen(v, 40);
        await v.reload();
        // Four blocks of a second each: a third of one block on Sepolia.
        for (const n of v.nodes) n.trail = 4;
        const first = await confirmOld(old);
        await v.set({ prompt: POOL.toLowerCase() });
        const again = v.within(120_000, "sendPending");
        const asked = await Promise.race([
          v.page
            .waitForFunction(() => window.page.extension.held.length > 0)
            .then(() => true),
          again.then(() => false),
        ]);
        for (const n of v.nodes) n.trail = 0;
        if (asked) await v.page.evaluate(() => window.page.extension.release());
        const r = await again;
        const pending = await v.settle(20_000);
        judge(
          "100 declined after its approval, 40 confirmed in the old window, sendPending while the read nodes trail: 40 shielded once",
          (await paid(v)) === usd(40),
          {
            declined: brief(declined),
            first,
            sendPending: brief(r),
            pending,
            paid: await paid(v),
            holds: await v.holds(),
          },
        );
        await v.close();
      },
      async approvalWindow() {
        const v = await visitor({ funded: true });
        await v.set({ prompt: TOKEN.toLowerCase() });
        void v.call("shield", "hUSD", usd(10)).catch(() => undefined);
        await v.page.waitForFunction(
          () => window.page.extension.held.length > 0,
          undefined,
          { timeout: 120_000 },
        );
        const old = await v.page.evaluate(() => window.page.extension.held[0]);
        await v.reload();
        const pending = await v.settle(5_000);
        const next = await v.within(120_000, "shield", "hUSD", usd(10));
        const late = await confirmOld(old);
        const third = await v.within(120_000, "shield", "hUSD", usd(10));
        judge(
          "the approval window open across a reload, confirmed late: two shields, 20 in all",
          next.ok && third.ok && (await paid(v)) === usd(20),
          { pending, next: brief(next), late, third: brief(third) },
        );
        await v.close();
      },
      async otherAccount() {
        const v = await visitor({ funded: true });
        await windowOpen(v, 10);
        await v.reload();
        const spare = Wallet.createRandom().address;
        await give(spare);
        await rpc(world.fork.url, "anvil_impersonateAccount", [spare]);
        await v.page.evaluate((a) => window.page.connects(a), spare);
        const r = await v.within(120_000, "sendPending");
        judge(
          "sendPending from another account than the one that asked: it says which account can",
          r.ok || r.message.toLowerCase().includes(v.address.toLowerCase()),
          brief(r),
        );
        note("pending() after it", await v.settle(4_000));
        await v.close();
      },
    };
    const only = process.env.ONLY?.split(",");
    await inBatches(
      Object.entries(cases).filter(([n]) => !only || only.includes(n)),
      3,
      ([, run]) => run(),
    );
  },

  // ---- two calls at once ----
  async together() {
    const v = await visitor({ funded: true });
    note("shield 100", brief(await v.call("shield", "hUSD", usd(100))));
    const both = (...calls) =>
      v.page.evaluate(
        (calls) =>
          Promise.all(calls.map((c) => window.page.within(200_000, ...c))),
        calls,
      );
    const [p1, p2, p3] = [0, 1, 2].map(() => Wallet.createRandom().address);
    const pair = async (what, calls, good) => {
      const r = await both(...calls);
      judge(what, await good(r), r.map(brief));
    };
    const one = (r) =>
      r.filter((x) => x.ok).length === 1 &&
      r.filter((x) => x.code === "ACTION_OPEN").length === 1;
    await pair(
      "two shields at once: one runs",
      [
        ["shield", "hUSD", usd(1)],
        ["shield", "hUSD", usd(1)],
      ],
      async (r) => one(r) && (await v.holds()) === usd(101),
    );
    await pair(
      "two cash outs at once: one runs",
      [
        ["cashOut", "hUSD", usd(1), p1],
        ["cashOut", "hUSD", usd(1), p1],
      ],
      async (r) => one(r) && (await purse(p1)) === usd(1),
    );
    await pair(
      "a cash out and sendPending at once: paid once",
      [["sendPending"], ["cashOut", "hUSD", usd(1), p2]],
      async () => (await purse(p2)) <= usd(1),
    );
    note("p2 holds", await purse(p2));
    await pair(
      "a cash out with balance, pending and newAddress beside it: all answer",
      [
        ["cashOut", "hUSD", usd(1), p3],
        ["balance"],
        ["pending"],
        ["newAddress"],
        ["pending"],
        ["balance"],
        ["newAddress"],
      ],
      async (r) => r.every((x) => x.ok) && (await purse(p3)) === usd(1),
    );
    // pending() pressed again and again while a cash out lands.
    const p4 = Wallet.createRandom().address;
    const polled = await v.page.evaluate(
      async ([amount, to]) => {
        const said = [];
        let on = true;
        const poll = (async () => {
          while (on) {
            const r = await window.page.call("pending");
            if (r.value !== null) said.push(r.value ?? r);
            await new Promise((go) => setTimeout(go, 50));
          }
        })();
        const out = await window.page.call(
          "cashOut",
          "hUSD",
          BigInt(amount),
          to,
        );
        await new Promise((go) => setTimeout(go, 3_000));
        on = false;
        await poll;
        return { out, said: [...new Set(said.map((s) => s.status ?? s.code))] };
      },
      [String(usd(2)), p4],
    );
    judge(
      "pending() asked without a break beside a cash out: paid once, and told",
      polled.out.ok && (await purse(p4)) === usd(2),
      { out: brief(polled.out), said: polled.said },
    );
    const left = await v.holds();
    judge(
      "the balance adds up",
      left === usd(101 - 1 - 1 - 2) - (await purse(p2)),
      left,
    );
    await v.close();
  },

  // ---- close() in the middle of a payment, and open again ----
  async closing() {
    const one = async ([step, after, window]) => {
      const v = await visitor({ funded: true });
      await v.call("shield", "hUSD", usd(100));
      const to = Wallet.createRandom().address;
      const warm = await v.within(120_000, "cashOut", "hUSD", usd(1), to);
      if (window) await v.set({ prompt: POOL.toLowerCase() });
      else
        await v.page.evaluate(
          (c) => {
            window.page.change = c;
          },
          {
            step,
            action: step === "reading" ? undefined : "withdraw",
            run: "close",
            after,
          },
        );
      const running = v.within(300_000, "cashOut", "hUSD", usd(10), to);
      let old = null;
      if (window) {
        await v.page.waitForFunction(
          () => window.page.extension.held.length > 0,
          undefined,
          { timeout: 120_000 },
        );
        await v.page.evaluate(() => window.page.changes.close());
        old = await v.page.evaluate(() => window.page.extension.held[0]);
      }
      const first = await running;
      await v.page.evaluate(() => window.page.closed);
      const opened = await v.open({ replace: true });
      if (old) {
        // The visitor confirms the window that stayed open.
        await v.page.evaluate(() => {
          window.page.extension.prompt = "accept";
          window.page.extension.release();
        });
      }
      const pending = await v.settle(20_000);
      const between = await purse(to);
      const again = await v.within(200_000, "cashOut", "hUSD", usd(10), to);
      let out = null;
      if (again.code === "ACTION_OPEN") {
        out = await v.within(120_000, "sendPending");
        note(`closed at ${step}: sendPending`, brief(out));
      }
      const got = (await purse(to)) - usd(1);
      // Asked twice: 20 is right only when the first was told as landed, or never told to have failed for good.
      const told = pending === "landed" || again.code === "EARLIER_LANDED";
      const want = again.ok && told ? usd(20) : usd(10);
      judge(
        `close() at ${window ? "the open window" : step + (after ? ` +${after} ms` : "")} of a cash out, opened again: told right, paid right`,
        opened.ok && got === want,
        {
          warm: warm.ok,
          first: brief(first),
          opened: brief(opened),
          pending,
          between: between - usd(1),
          again: brief(again),
          got,
          holds: await v.holds(),
        },
      );
      await v.close();
    };
    await inBatches(
      [
        ["reading", 0],
        ["proving", 0],
        ["sending", 0],
        ["sending", 400],
        ["confirming", 0],
        ["sending", 0, true],
      ],
      3,
      one,
    );
  },

  // ---- a worker that is only slow ----
  async slow() {
    const RATE = Number(process.env.RATE ?? 6);
    await build({
      root: HERE,
      configFile: false,
      logLevel: "warn",
      ssr: { external: true },
      build: { ssr: "src/manyNotes.js", outDir: join(HERE, "dist/node") },
    });
    const { pool, BIG, PHRASE } = await import(
      pathToFileURL(join(HERE, "dist/node/manyNotes.js")).href
    );
    const slowServer = await chromium.launchServer({
      headless: true,
      channel: "chromium",
      args: [`--remote-debugging-port=${PORT + 9}`],
    });
    const browser = await chromium.connect(slowServer.wsEndpoint());
    const cdp = await devtools(PORT + 9, slowServer.process().pid);
    const keep = world.browser;
    world.browser = browser;
    try {
      for (const [notes, payers] of (process.env.SHAPES ?? "100x50,500x250")
        .split(",")
        .map((s) => s.split("x").map(Number))) {
        const chain = await pool(notes, payers);
        const node = await simNode(PORT + 5, chain);
        for (const rate of [1, RATE]) {
          const v = await visitor({
            open: false,
            phrase: PHRASE,
            worker: { big: BIG, rpcUrls: [node.url, node.url] },
          });
          const opened = await v.open();
          const speed = await cdp.throttleWorkers(rate);
          const r = await v.within(400_000, "balance");
          const what = `${notes} notes at ${payers + 1} addresses, worker ${rate} times slower (a fixed loop ${speed.before} -> ${speed.after} ms)`;
          judge(`${what}: a first balance answers`, r.ok === true, brief(r));
          if (r.ok)
            note(
              "  and the next one",
              brief(await v.within(400_000, "balance")),
            );
          else {
            note("  the next call", brief(await v.within(400_000, "balance")));
            await cdp.full();
            await v.page.reload();
            await v.page.waitForFunction(() => window.ready === true);
            note("  opened after a reload", brief(await v.open()));
            await cdp.throttleWorkers(rate);
            note("  its balance", brief(await v.within(400_000, "balance")));
          }
          if (!opened.ok) note("open", brief(opened));
          await cdp.full();
          await v.close();
        }
        node.close();
      }
    } finally {
      await cdp.full();
      cdp.close();
      world.browser = keep;
      await browser.close();
      await slowServer.close();
    }
  },

  // ---- a slow line on the first visit ----
  async download() {
    const only = process.env.KBIT?.split(",").map(Number) ?? [1_600, 800, 400];
    for (const kbit of only) {
      const site = await serve(PORT + 6, (kbit * 1_000) / 8);
      const own = await world.browser.newContext();
      own.setDefaultTimeout(240_000);
      const v = await visitor({ site, open: false, context: own });
      const tries = [];
      for (let i = 0; i < 4; i++) {
        if (i > 0) {
          await v.page.reload();
          await v.page.waitForFunction(() => window.ready === true);
        }
        const from = site.sent();
        const r = await v.open({ ms: 240_000 });
        tries.push({
          ...brief(r),
          sentKB: Math.round((site.sent() - from) / 1e3),
        });
        if (r.ok) break;
      }
      judge(
        `first visit at ${kbit} kbit/s, files gzipped: the wallet opens at the first try`,
        tries[0].ok === true,
        tries,
      );
      await v.close();
      site.close();
    }
  },
};
const CHAINLESS = new Set(["worker", "twice", "blocked", "slow", "download"]);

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
const renderers = (pid) =>
  tree(pid).filter((p) => {
    try {
      return readFileSync(`/proc/${p}/cmdline`, "utf8").includes(
        "--type=renderer",
      );
    } catch {
      return false;
    }
  });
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
