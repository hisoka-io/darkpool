// Several visitors at once with the switch on: each opens the transport, reads the pool every few seconds, and leaves
// after a while for a new visitor to come. Live entry nodes carry this, so agree a time with their operator first.
// Usage: node road/many.mjs   env: N (2), MINUTES (0.6), STAY_S (120), PORT (18900), RPC, POOL, ROAD_BROWSER
import {
  directRpc,
  openBrowser,
  report,
  RPC_URL,
  servePages,
} from "./serve.mjs";

const { env } = process;
const visitors = Number(env.N ?? "2");
const minutes = Number(env.MINUTES ?? "0.6");
const stay = Number(env.STAY_S ?? "120") * 1_000;
const pool = env.POOL ?? "0x17621323035148285F78638da2E28312f92D6250";
const end = Date.now() + minutes * 60_000;
const pages = await servePages({ port: Number(env.PORT ?? "18900") });
const browser = await openBrowser();
const hosts = new Set();
const visits = [];

/** One visit, inside the page: how long the opening took, then each read's time or its error. */
const visit = ({ rpc, pool, ms }) =>
  new Promise((done) => {
    const seen = {
      ready: null,
      reads: [],
      failed: [],
      states: [],
      waiting: null,
    };
    const start = performance.now();
    const transport = window.openTransport({
      mode: "nox",
      relayerUrl: null,
      rpcUrls: [rpc],
    });
    transport.subscribe((s) => {
      if (seen.states.at(-1) !== s.network) seen.states.push(s.network);
    });
    let asked = null;
    const finish = () => {
      if (asked !== null) seen.waiting = Math.round(performance.now() - asked);
      transport.close();
      done(seen);
    };
    const last = setTimeout(finish, ms);
    transport.ready
      .then(async () => {
        seen.ready = Math.round(performance.now() - start);
        while (performance.now() - start < ms - 5_000) {
          const t = performance.now();
          asked = t;
          await transport.rpc("eth_getBalance", [pool, "latest"]).then(
            () => seen.reads.push(Math.round(performance.now() - t)),
            (e) => seen.failed.push(String(e.message).slice(0, 120)),
          );
          asked = null;
          await new Promise((ok) =>
            setTimeout(ok, 3_000 + 3_000 * Math.random()),
          );
        }
      })
      .catch((e) => seen.failed.push(String(e)))
      .finally(() => {
        clearTimeout(last);
        finish();
      });
  });

async function visitor(nth) {
  // Visitors come one after another, not all in one second.
  await new Promise((ok) => setTimeout(ok, nth * 1_500));
  while (end - Date.now() > 15_000) {
    const context = await browser.newContext();
    context.on("request", (r) => {
      const { protocol, host } = new URL(r.url());
      if (/^https?:$/.test(protocol)) hosts.add(host);
    });
    const page = await context.newPage();
    await page.goto(`${pages.origin}/open.html`);
    await page.waitForFunction(() => window.openTransport !== undefined);
    const ms = Math.min(stay, end - Date.now());
    visits.push(await page.evaluate(visit, { rpc: RPC_URL, pool, ms }));
    await context.close();
  }
}

await directRpc("eth_chainId", []);
await Promise.all(Array.from({ length: visitors }, (_, i) => visitor(i)));
await browser.close();
pages.close();

const at = (list, share) =>
  [...list].sort((a, b) => a - b)[Math.floor((list.length - 1) * share)];
const reads = visits.flatMap((v) => v.reads);
const failed = visits.flatMap((v) => v.failed);
const opened = visits.map((v) => v.ready).filter((ms) => ms !== null);
report(
  {
    visitors,
    minutes,
    visits: visits.length,
    openMs: { median: at(opened, 0.5), most: at(opened, 1) },
    reads: reads.length,
    readMs: { median: at(reads, 0.5), p95: at(reads, 0.95) },
    reopened: visits.filter((v) => v.states.lastIndexOf("connecting") > 0)
      .length,
    failed,
    unansweredAtTheEndMs: visits
      .map((v) => v.waiting)
      .filter((ms) => ms !== null),
  },
  {
    "each visit opened within 20 s":
      opened.length === visits.length && opened.every((ms) => ms < 20_000),
    "99 of 100 reads answered":
      reads.length > 0 && failed.length <= reads.length / 100,
    "no host but the page's own":
      hosts.size === 1 && pages.origin.endsWith(`/${[...hosts][0]}`),
  },
);
