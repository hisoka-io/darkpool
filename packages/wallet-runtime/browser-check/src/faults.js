// Fault cases for the browser prover and the browser store. faults.mjs drives them, one case per page load.
import { Wallet } from "ethers";
import { BrowserProver } from "@hisoka/prover/browser";
import {
  BrowserStore,
  holdWallet,
  HowlClient,
  SealedStore,
} from "@hisoka/wallet-runtime/browser";
import { SeedRoot } from "@hisoka/wallets/keys";
import {
  SIM_CHAIN_ID,
  SIM_KEYSTORE,
  SIM_POOL,
  SIM_START_BLOCK,
  SIM_TOKEN,
  SimChain,
  SimNode,
  simProver,
} from "../../src/__tests__/fixtures/simPool.ts";
import { noirWasm } from "./noir.js";

const PHRASE =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const HOST = `${location.origin}/srs`;
const sleep = (ms) => new Promise((ok) => setTimeout(ok, ms));
const HUNG = "HUNG";
/** What `p` settles to inside `ms`, or HUNG. */
const settle = (p, ms) =>
  Promise.race([
    p.then(
      (v) => `ok${v?.verified === undefined ? "" : ` verified ${v.verified}`}`,
      (e) => `${e?.name ?? "error"}: ${e?.message ?? e}`.slice(0, 300),
    ),
    sleep(ms).then(() => HUNG),
  ]);

/** One satisfiable witness per circuit, from the client's own path over the pool in memory. */
async function witnesses() {
  const seen = {};
  const recorder = Object.fromEntries(
    Object.keys(simProver).map((c) => [
      c,
      (w) => {
        seen[c] ??= w;
        return simProver[c](w);
      },
    ]),
  );
  const chain = await SimChain.start();
  const node = new SimNode(chain);
  const signer = Wallet.createRandom().connect(node);
  chain.mint(SIM_TOKEN, signer.address, 1_000n);
  const client = await HowlClient.open({
    provider: node,
    signer,
    config: {
      chainId: SIM_CHAIN_ID,
      pool: SIM_POOL,
      keystore: SIM_KEYSTORE,
      startBlock: SIM_START_BLOCK,
    },
    seed: await SeedRoot.fromMnemonic(PHRASE),
    prover: recorder,
    logSpan: 1_000,
    receiptPollMs: 5,
    receiptTimeoutMs: 10_000,
    log: () => undefined,
  });
  const unspent = async () => HowlClient.unspent(await client.sync());
  await client.deposit(SIM_TOKEN, 100n);
  const [shielded] = await unspent();
  const own = await client.nextAddress(await client.sync());
  await client.transfer(shielded.leafIndex, own.address, 30n, [1n, 2n]);
  const change = (await unspent()).find((n) => n.note.value === 70n);
  await client.split(change.leafIndex, 20n);
  const parts = (await unspent()).filter((n) => n.note.value !== 30n);
  await client.join(parts[0].leafIndex, parts[1].leafIndex);
  const joined = (await unspent()).find((n) => n.note.value === 70n);
  await client.withdraw(joined.leafIndex, 60n, Wallet.createRandom().address);
  return seen;
}

const prover = (options = {}) =>
  new BrowserProver({ noirWasm, srsHosts: [HOST], ...options });
const matches = async (circuit, w, proved) =>
  JSON.stringify(proved.publicInputs) ===
  JSON.stringify((await simProver[circuit](w)).publicInputs);

const CASES = {
  async pair() {
    const w = await witnesses();
    const p = prover();
    const jobs = ["deposit", "transfer", "deposit", "join", "split"];
    const proofs = await Promise.all(jobs.map((c) => p[c](w[c])));
    const right = await Promise.all(
      jobs.map((c, i) => matches(c, w[c], proofs[i])),
    );
    await p.close();
    return { right, verified: proofs.map((x) => x.verified) };
  },

  async grow(query) {
    const w = await witnesses();
    const p = prover();
    await p.warmUp();
    const order = ["deposit", "transfer", "split", "join", "withdraw"];
    const seen = [];
    for (let i = 0; i < Number(query.get("n") ?? 20); i++) {
      const c = order[i % 5];
      const t = performance.now();
      await p[c](w[c]);
      const ms = Math.round(performance.now() - t);
      seen.push(`${c} ${ms} ms ${await window.residentMB()} MB`);
    }
    await p.close();
    await sleep(500);
    return { seen, afterCloseMB: await window.residentMB() };
  },

  async restarts() {
    const seen = [];
    for (let i = 0; i < 16; i++) {
      const p = prover();
      await p.warmUp();
      await p.close();
      await sleep(300);
      seen.push(await window.residentMB());
    }
    return seen;
  },

  // close() at `after` ms into a proof; then the next proof on the same prover.
  async closeDuring(query) {
    const w = await witnesses();
    const p = prover();
    await p.warmUp();
    const running = p.transfer(w.transfer);
    await sleep(Number(query.get("after")));
    const closed = settle(p.close(), 60_000);
    const first = await settle(running, 60_000);
    return {
      proof: first,
      close: await closed,
      next: await settle(p.deposit(w.deposit), 60_000),
    };
  },

  async closeWhileStarting() {
    const w = await witnesses();
    const p = prover();
    const running = p.transfer(w.transfer);
    const closed = settle(p.close(), 60_000);
    return {
      proof: await settle(running, 60_000),
      close: await closed,
      next: await settle(p.deposit(w.deposit), 60_000),
    };
  },

  // The driver answers one request wrong; the second try has every file.
  async firstStartFails(query) {
    const w = await witnesses();
    const p = prover();
    const wait = Number(query.get("wait") ?? 20_000);
    const first = await settle(p.warmUp(), wait);
    await window.heal();
    return {
      first,
      second: await settle(p.warmUp(), wait),
      proof: await settle(p.deposit(w.deposit), wait),
    };
  },

  async closeAfterFailedStart() {
    const p = prover({ srsHosts: [`${location.origin}/nothing-here`] });
    const warm = settle(p.warmUp(), 20_000);
    return { close: await settle(p.close(), 20_000), warm: await warm };
  },

  async stalledHost() {
    const p = prover({ srsHosts: [`${location.origin}/stall`, HOST] });
    return { warmUp: await settle(p.warmUp(), 45_000) };
  },

  async badCache() {
    const cache = await caches.open("howl-srs");
    const p = prover();
    await p.warmUp();
    await p.close();
    const keys = await cache.keys();
    for (const k of keys)
      await cache.put(k, new Response(new Uint8Array(4_194_304).fill(9)));
    const again = await settle(prover().warmUp(), 30_000);
    const digest = async (k) =>
      Array.from(
        new Uint8Array(
          await crypto.subtle.digest(
            "SHA-256",
            await (await cache.match(k)).arrayBuffer(),
          ),
        ),
        (b) => b.toString(16).padStart(2, "0"),
      ).join("");
    const healed = [];
    for (const k of keys) healed.push(k.url.endsWith(await digest(k)));
    return { rows: keys.length, again, healed };
  },

  async badHost() {
    return {
      badOnly: await settle(
        prover({ srsHosts: [`${location.origin}/wrong`] }).warmUp(),
        20_000,
      ),
      badThenGood: await settle(
        prover({ srsHosts: [`${location.origin}/wrong`, HOST] }).warmUp(),
        20_000,
      ),
      cached: (await (await caches.open("howl-srs")).keys()).length,
    };
  },

  // The driver ends the prover's worker, as a browser short of memory does; then two proofs.
  async workerGone() {
    const w = await witnesses();
    const p = prover();
    await p.deposit(w.deposit);
    await window.endWorker();
    return {
      proof: await settle(p.deposit(w.deposit), 30_000),
      next: await settle(p.deposit(w.deposit), 30_000),
      close: await settle(p.close(), 30_000),
    };
  },

  // The driver plants one failed allocation inside the first proof.
  async trap() {
    const w = await witnesses();
    const p = prover();
    await p.warmUp();
    return {
      first: await settle(p.deposit(w.deposit), 60_000),
      second: await settle(p.deposit(w.deposit), 60_000),
      third: await settle(p.deposit(w.deposit), 60_000),
    };
  },

  async badWitness() {
    const w = await witnesses();
    const p = prover();
    const bad = {
      ...w.deposit,
      note: { ...w.deposit.note, value: w.deposit.note.value + 1n },
      ownerTag: 5n,
    };
    return {
      bad: await settle(p.deposit(bad), 60_000),
      next: await settle(p.deposit(w.deposit), 60_000),
    };
  },

  async openStore() {
    window.store = await BrowserStore.open();
    await window.store.set("row", "1");
    return "open";
  },
  async wipe() {
    const r = indexedDB.deleteDatabase("howl-wallet");
    const wiped = await settle(
      new Promise((ok, no) => {
        r.onsuccess = () => ok({});
        r.onerror = () => no(r.error);
      }),
      5_000,
    );
    return {
      wiped,
      open: await settle(BrowserStore.open(), 10_000),
    };
  },
  async openOnly() {
    return settle(BrowserStore.open(), 10_000);
  },
  async newerVersion() {
    const r = indexedDB.open("howl-wallet", 2);
    return settle(
      new Promise((ok, no) => {
        r.onsuccess = () => ok({});
        r.onerror = () => no(r.error);
      }),
      8_000,
    );
  },
  // First visit in two tabs: each finds no phrase, makes its own wallet and saves it.
  async firstVisit(query) {
    const store = await BrowserStore.open();
    const found = await store.loadPhrase();
    const mine = `wallet of tab ${query.get("tab")}`;
    const release = await holdWallet(mine);
    await window.bothReady();
    if (found === null) await store.savePhrase(mine);
    window.release = release;
    return { found, mine };
  },
  async loadPhrase() {
    return (await BrowserStore.open()).loadPhrase();
  },
  async savePhrase() {
    const store = await BrowserStore.open();
    await store.savePhrase(
      "legal winner thank year wave sausage worth useful legal winner thank yellow",
    );
    return "saved";
  },
  async hold() {
    window.release = await holdWallet("wallet-one");
    return "held";
  },
  async holdProving() {
    window.release = await holdWallet("wallet-one");
    window.store = await BrowserStore.open();
    window.prover = prover();
    await window.prover.warmUp();
    return "held, prover warm";
  },
  async holdAtOnce() {
    const tries = await Promise.allSettled(
      Array.from({ length: 5 }, () => holdWallet("wallet-one")),
    );
    return tries.map((t) => t.reason?.code ?? t.status);
  },
  async defaults(query) {
    const w = await witnesses();
    const host = query.get("host");
    const p = new BrowserProver({
      noirWasm,
      srsHosts: host ? [host] : [HOST],
    });
    const warm = await settle(p.warmUp(), 60_000);
    return {
      isolated: crossOriginIsolated,
      warm,
      proof: await settle(p.deposit(w.deposit), 60_000),
      workers: await window.workers(),
    };
  },
  async writeThenDie() {
    const store = await BrowserStore.open();
    await store.setMany([["last", "written"]]);
    await window.die();
    return "alive";
  },
  async readLast() {
    return (await BrowserStore.open()).get("last");
  },
  async away() {
    return "away";
  },
  async tryHold() {
    return holdWallet("wallet-one").then(
      () => "held",
      (e) => e.code ?? String(e),
    );
  },
  async order(query) {
    const seen = {};
    for (const kb of [100, 2000, 10000]) {
      const inner = await BrowserStore.open(`order-${kb}`);
      const store = await SealedStore.open(
        inner,
        "p",
        new Uint8Array(32).fill(7),
      );
      let stale = 0;
      for (let i = 0; i < 20; i++) {
        await Promise.all([
          store.setMany([
            ["history", "x".repeat(kb * 1000)],
            ["counter", "1"],
          ]),
          store.setMany([["counter", "2"]]),
        ]);
        if ((await store.get("counter")) !== "2") stale++;
      }
      seen[`${kb} KB beside it`] = `${stale} of 20 kept the older value`;
    }
    return seen;
  },
  async forget() {
    const store = await BrowserStore.open();
    await store.savePhrase(
      "legal winner thank year wave sausage worth useful legal winner thank yellow",
    );
    await store.forgetPhrase();
    return `forgotten, now ${await store.loadPhrase()}`;
  },
  // Every way the database can refuse to open, as the page sees it.
  async refusedOpen() {
    const open = IDBFactory.prototype.open;
    IDBFactory.prototype.open = () => {
      throw new DOMException("denied", "SecurityError");
    };
    const refused = await BrowserStore.open().catch((e) => e);
    IDBFactory.prototype.open = open;
    return { name: refused.name, code: refused.code };
  },
  async twoWallets() {
    const store = await BrowserStore.open("sealed-pair");
    const key = (n) => new Uint8Array(32).fill(n);
    const a = await SealedStore.open(store, "p", key(1));
    await a.setMany([["\ufeffmemo", "\ufefftext"]]);
    return JSON.stringify(await a.get("\ufeffmemo"));
  },
};

export const run = (query, log) => CASES[query.get("case")](query, log);
