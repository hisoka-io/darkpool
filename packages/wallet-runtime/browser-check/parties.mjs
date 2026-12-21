// Who learns what: whole journeys in Chromium over a local fork of the deployed Sepolia pool (testnet only), with every
// request each party gets written down. A shields, pays B and cashes out through a relayer, reloads in between, and is
// restored from its phrase in a clean browser; B receives and cashes out. Then each party is asked what it can tell from
// its own notes and the public chain. A line that says FAIL is something a party learned.
//
// Usage: PORT=18880 node parties.mjs   (needs `pnpm build` and `npm ci` here; the four ports after PORT are used too)
//   REPORT=<file> writes everything the parties saw
import { createServer } from "node:http";
import { readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, extname, join, normalize } from "node:path";
import { fileURLToPath } from "node:url";
import { getAddress, id, Interface, JsonRpcProvider, Wallet } from "ethers";
import { chromium } from "playwright";
import { build } from "vite";
import { howl } from "./vite.config.js";
import { fund, rpc, startFork } from "./fork.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const DIST = join(HERE, "dist/parties");
const PORT = Number(process.env.PORT ?? "18880");
const [SITE, FORK, FIRST, SPARE, OWN] = [0, 1, 2, 3, 4].map((i) => PORT + i);
const POOL = "0x17621323035148285F78638da2E28312f92D6250";
const TOKEN = "0x3EDc4CdE13C5A1784E7e2b427094C473210356c8";
const RULE_OF = id("ruleOf(address)").slice(0, 10);
const EXPIRY_S = 1_800n;
const husd = (n) => BigInt(n) * 10n ** 6n;
const fresh = () => Wallet.createRandom();
const EVENTS = new Interface([
  "event Withdrawal(bytes32 indexed nullifierHash, address indexed recipient, address relayer)",
  "event Deposited(address indexed depositor, address indexed asset, uint256 value)",
  "event CheckpointSaved(bytes32 indexed root, uint256 leafCount)",
  "event NullifierSpent(bytes32 indexed nullifierHash)",
  "event SenderRecord(uint256 record0, uint256 record1)",
  "event NewNote(uint256 indexed leafIndex, bytes32 indexed commitment, uint256 ephemeralPK_x, bytes32[5] packedCiphertext)",
  "event NewPrivateMemo(uint256 indexed leafIndex, bytes32 indexed commitment, uint256 indexed tag, uint256 ephemeralPK_x, uint256 cekWrap, bytes32[7] packedCiphertext)",
]);
const CALLS = new Interface([
  "function withdraw(bytes proof, bytes32[] publicInputs, tuple(address submitter, uint64 expiry, uint256[2] record) context, bytes32 intentHash)",
  "function privateTransfer(bytes proof, bytes32[] publicInputs, tuple(address submitter, uint64 expiry, uint256[2] record) context)",
]);

const say = (line) => console.log(line);
const failures = [];
const learns = (who, what, got) => {
  const bad = Array.isArray(got) ? got.length > 0 : got;
  say(`${bad ? "FAIL" : "ok  "} ${who}: ${what}: ${JSON.stringify(got)}`);
  if (bad) failures.push(`${who}: ${what}`);
};

const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "*",
  "Cross-Origin-Resource-Policy": "cross-origin",
};
const bodyOf = async (req) => {
  const parts = [];
  for await (const part of req) parts.push(part);
  return Buffer.concat(parts).toString();
};
const listen = (server, port) =>
  new Promise((ok, no) =>
    server.once("error", no).listen(port, "127.0.0.1", () => ok(server)),
  );

/** A node that answers over the fork and writes down each request, by connection: the path stands for the visitor's IP. */
async function recordingNode(name, port, forkUrl, heard) {
  return listen(
    createServer(async (req, res) => {
      if (req.method === "OPTIONS") {
        res.writeHead(204, cors).end();
        return;
      }
      const body = await bodyOf(req);
      for (const { method, params } of [JSON.parse(body)].flat())
        heard.push({
          at: Date.now(),
          node: name,
          from: req.url.slice(1),
          method,
          params,
        });
      const answer = await fetch(forkUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body,
      });
      res
        .writeHead(answer.status, {
          ...cors,
          "Content-Type": "application/json",
        })
        .end(await answer.text());
    }),
    port,
  );
}

const MIME = {
  ".html": "text/html",
  ".js": "text/javascript",
  ".wasm": "application/wasm",
};
const POINTS = {
  "/srs/g1_compressed.dat": "bn254_g1_compressed.dat",
  "/srs/g2.dat": "bn254_g2.dat",
};

/** The page's own server, and the relayer behind /relay: it lands a call from an account of its own. */
async function site(port, relayer, asked) {
  let turn = Promise.resolve();
  return listen(
    createServer(async (req, res) => {
      const path = new URL(req.url, "http://x").pathname;
      if (path === "/relay") {
        const given = JSON.parse(await bodyOf(req));
        asked.push({ at: Date.now(), ...given });
        turn = turn.then(async () => {
          try {
            const tx = await relayer.sendTransaction({
              to: given.call.to,
              data: given.call.data,
            });
            const receipt = await tx.wait();
            res.end(
              JSON.stringify({
                status: "included",
                txHash: tx.hash,
                blockNumber: receipt.blockNumber,
              }),
            );
          } catch (err) {
            res.end(
              JSON.stringify({
                status: "not-sent",
                stage: "relayer",
                detail: String(err.shortMessage ?? err.message),
              }),
            );
          }
        });
        return;
      }
      try {
        const body = readFileSync(
          POINTS[path] === undefined
            ? join(DIST, normalize(path))
            : join(
                process.env.SRS_DIR ?? join(homedir(), ".howl-srs"),
                POINTS[path],
              ),
        );
        res
          .writeHead(200, {
            "Content-Type": MIME[extname(path)] ?? "application/octet-stream",
            "Cross-Origin-Opener-Policy": "same-origin",
            "Cross-Origin-Embedder-Policy": "require-corp",
          })
          .end(
            path.endsWith("g1_compressed.dat")
              ? body.subarray(0, 4_194_304)
              : body,
          );
      } catch {
        res.writeHead(404).end();
      }
    }),
    port,
  );
}

const servers = [];
let fork = null;
let browser = null;
let code = 0;
try {
  if (process.env.SKIP_BUILD !== "1")
    await build({
      ...howl,
      root: HERE,
      configFile: false,
      logLevel: "warn",
      build: {
        target: "esnext",
        outDir: DIST,
        emptyOutDir: true,
        rollupOptions: { input: join(HERE, "parties.html") },
      },
    });
  fork = await startFork({ port: FORK });
  const chain = new JsonRpcProvider(fork.url, 11155111, {
    staticNetwork: true,
    cacheTimeout: -1,
    pollingInterval: 300,
  });
  const relayer = fresh().connect(chain);
  await rpc(fork.url, "anvil_setBalance", [
    relayer.address,
    "0xde0b6b3a7640000",
  ]);
  const heard = [];
  const asked = [];
  for (const [name, port] of [
    ["first", FIRST],
    ["spare", SPARE],
    ["own", OWN],
  ])
    servers.push(await recordingNode(name, port, fork.url, heard));
  servers.push(await site(SITE, relayer, asked));

  browser = await chromium.launch({ headless: true });
  const seenElsewhere = [];
  const consoleLines = [];
  const marks = [];
  const person = async (name) => {
    const context = await browser.newContext();
    const page = await context.newPage();
    let job;
    await page.exposeFunction("howlJob", () => job);
    await page.exposeFunction("howlMark", (call) => {
      marks.push({ at: Date.now(), who: name, call });
    });
    page.on("console", (m) => consoleLines.push(`${name}: ${m.text()}`));
    page.on("pageerror", (e) => consoleLines.push(`${name}: ${e.message}`));
    context.on("request", (r) => {
      const { port, origin } = new URL(r.url());
      if (![SITE, FIRST, SPARE, OWN].includes(Number(port)))
        seenElsewhere.push(origin);
    });
    let visited = false;
    return {
      visit: async (next) => {
        job = {
          rpcUrls: [
            `http://127.0.0.1:${FIRST}/${name}`,
            `http://127.0.0.1:${SPARE}/${name}`,
          ],
          ownUrl: `http://127.0.0.1:${OWN}/${name}`,
          relay: `http://127.0.0.1:${SITE}/relay`,
          srs: `http://127.0.0.1:${SITE}/srs`,
          ...next,
        };
        if (visited) await page.reload();
        else await page.goto(`http://127.0.0.1:${SITE}/parties.html`);
        visited = true;
        const r = await page.evaluate(() => window.result);
        if (!r.ok) throw new Error(`${name}: ${r.error}`);
        return r.value;
      },
    };
  };
  const answer = (r, call) => {
    const a = r.answers.findLast((x) => x.call === call);
    if (a.refused !== undefined)
      throw new Error(`${call}: ${a.refused.message.slice(0, 300)}`);
    return a.answer;
  };

  const a = {
    phrase: fresh().mnemonic.phrase,
    key: fresh(),
    out: fresh().address,
  };
  const b = { phrase: fresh().mnemonic.phrase, out: fresh().address };
  await fund(fork.url, a.key.address, TOKEN, husd(1_000));

  const pageB = await person("B");
  const visitB1 = await pageB.visit({
    phrase: b.phrase,
    calls: [["newAddress"], ["balance"]],
  });
  const hisoB = answer(visitB1, "newAddress");
  const pageA = await person("A");
  const visitA1 = await pageA.visit({
    phrase: a.phrase,
    key: a.key.privateKey,
    calls: [
      ["balance"],
      ["shield", "hUSD", husd(100)],
      ["balance"],
      ["pay", "hUSD", husd(30), hisoB],
      ["balance"],
      ["pay", "hUSD", husd(1), `${hisoB}x`],
      ["cashOut", "hUSD", husd(1), a.phrase],
    ],
  });
  const paid = answer({ answers: visitA1.answers.slice(0, 5) }, "pay");
  const visitA2 = await pageA.visit({
    key: a.key.privateKey,
    calls: [
      ["pending"],
      ["balance"],
      ["cashOut", "hUSD", husd(20), a.out],
      ["balance"],
      ["pending"],
    ],
  });
  const outA = answer(visitA2, "cashOut");
  const visitB2 = await pageB.visit({
    calls: [["balance"], ["cashOut", "hUSD", husd(10), b.out], ["balance"]],
  });
  const outB = answer(visitB2, "cashOut");
  const pageR = await person("R");
  const visitR = await pageR.visit({ phrase: a.phrase, calls: [["balance"]] });
  const husdOf = (r) =>
    answer(r, "balance").tokens.find((t) => t.symbol === "hUSD").total;
  say(
    `A holds ${husdOf(visitA2)}, B ${husdOf(visitB2)}, A restored elsewhere ${husdOf(visitR)}; ${asked.length} calls to the relayer`,
  );

  const logs = (
    await rpc(fork.url, "eth_getLogs", [
      { address: POOL, fromBlock: `0x${(fork.latest + 1).toString(16)}` },
    ])
  ).flatMap((l) => {
    const e = EVENTS.parseLog(l);
    return e === null
      ? []
      : [
          {
            name: e.name,
            args: e.args,
            block: Number(l.blockNumber),
            tx: l.transactionHash,
          },
        ];
  });
  const cashOuts = logs.filter((l) => l.name === "Withdrawal");
  const payments = logs.filter((l) => l.name === "NewPrivateMemo");
  const at = (who, node) =>
    heard.filter((h) => h.from === who && h.node === node);
  const ranges = (list) =>
    list
      .filter((h) => h.method === "eth_getLogs")
      .map(({ params: [f] }) => ({
        address: [f.address].flat().map((x) => getAddress(x)),
        from: Number(f.fromBlock),
        to: Number(f.toBlock),
      }));

  say("\n-- the chain, as anyone reads it");
  for (const [who, tx] of [
    ["A's cash out", outA.txHash],
    ["A's payment", paid.txHash],
    ["B's cash out", outB.txHash],
  ]) {
    const { input } = await rpc(fork.url, "eth_getTransactionByHash", [tx]);
    const call = CALLS.parseTransaction({ data: input });
    const root = call.args[1][call.name === "withdraw" ? 9 : 7];
    const saves = logs.filter((l) => l.name === "CheckpointSaved");
    const i = saves.findIndex((s) => s.args.root === root);
    const alone =
      i > 0 &&
      !logs.some((l) => l.tx === saves[i].tx && l.name === "SenderRecord");
    const minted = !alone
      ? []
      : [
          ...new Set(
            logs
              .filter(
                (l) =>
                  l.args.leafIndex !== undefined &&
                  l.args.leafIndex >= saves[i - 1].args.leafCount &&
                  l.args.leafIndex < saves[i].args.leafCount,
              )
              .map((l) => l.tx),
          ),
        ];
    const what = minted.map((t) => {
      const shield = logs.find((l) => l.tx === t && l.name === "Deposited");
      return shield === undefined
        ? t === paid.txHash
          ? "A's payment"
          : t
        : `the shield of ${shield.args.depositor}`;
    });
    if (i >= 0)
      learns(
        "everyone",
        `${who} spends what came from`,
        minted.length === 1 ? what : [],
      );
    else say(`ok   everyone: ${who} proves under a root saved before this run`);
  }

  say("\n-- the first read node");
  for (const [who, truth] of [
    ["A", a.out],
    ["B", b.out],
  ]) {
    const single = ranges(at(who, "first")).filter(
      (r) => r.from === r.to && r.address.length === 2,
    );
    learns(
      "first node",
      `cash outs in the one block connection ${who} asked for (its own is ${truth})`,
      cashOuts
        .filter((c) => single.some((r) => r.from === c.block))
        .map((c) => c.args.recipient),
    );
  }
  // A sync reads the pool with its keystore; the pool alone is a wallet waiting for its own transaction.
  const looks = ranges(at("A", "first")).filter(
    (r) => r.address.length === 1 && r.address[0] === POOL,
  );
  learns(
    "first node",
    `payments that landed where connection A stopped looking (its own is ${paid.txHash.slice(0, 10)})`,
    payments
      .filter((p) =>
        looks.some(
          (r, i) =>
            looks[i + 1]?.from !== r.from &&
            p.block >= r.from &&
            p.block <= r.to &&
            p.block > (looks[i - 1]?.from === r.from ? looks[i - 1].to : 0),
        ),
      )
      .map((p) => p.tx.slice(0, 10)),
  );
  for (const [who, tx, truth] of [
    ["A's payment", paid.txHash, "A"],
    ["A's cash out", outA.txHash, "A"],
    ["B's cash out", outB.txHash, "B"],
  ]) {
    const { input } = await rpc(fork.url, "eth_getTransactionByHash", [tx]);
    const { expiry } = CALLS.parseTransaction({ data: input }).args[2];
    const behind = new Set();
    for (const h of heard.filter(
      (x) => x.node === "first" && x.method === "eth_getBlockByNumber",
    )) {
      if (!h.params[0].startsWith("0x")) continue;
      const block = await rpc(fork.url, "eth_getBlockByNumber", h.params);
      if (BigInt(block.timestamp) === expiry - EXPIRY_S) behind.add(h.from);
    }
    learns(
      "first node",
      `the connection that built ${who} (it was ${truth}), from the call's expiry`,
      [...behind],
    );
  }
  const relayed = asked
    .find((x) => x.call.data.length > 1_000)
    .call.data.slice(20, 200);
  // Only a shield asks for a token's deposit caps, and it does so before anything is sent.
  const caps = heard.find(
    (h) =>
      h.node === "first" &&
      h.from === "A" &&
      h.method === "eth_call" &&
      h.params[0].data.startsWith(RULE_OF),
  );
  const next = logs.find(
    (l) => l.name === "Deposited" && l.args.depositor !== undefined,
  );
  learns(
    "first node",
    `the account that shielded right after connection A asked for the deposit caps (its own is ${a.key.address})`,
    caps === undefined || next === undefined ? [] : [next.args.depositor],
  );
  const secrets = {
    "A's account": a.key.address.slice(2),
    "A's payout address": a.out.slice(2),
    "B's payout address": b.out.slice(2),
    "the payment's hash": paid.txHash.slice(2),
    "the cash out's hash": outA.txHash.slice(2),
    "a relayed call": relayed,
  };
  const holding = (text, set) =>
    Object.entries(set)
      .filter(([, v]) => text.toLowerCase().includes(v.toLowerCase()))
      .map(([k]) => k);
  learns(
    "first node",
    "named in a request",
    holding(JSON.stringify(heard.filter((h) => h.node === "first")), secrets),
  );
  say("\n-- the spare, the account's own node, the relayer, anyone else");
  learns(
    "spare",
    "requests while the first node answers",
    at("A", "spare").length > 0,
  );
  const paying = marks.find((m) => m.who === "A" && m.call === "pay").at;
  learns("own node", "requests once the shield is done", [
    ...new Set(
      at("A", "own")
        .filter((h) => h.at >= paying)
        .map((h) => h.method),
    ),
  ]);
  learns(
    "relayer",
    "handed the account or a phrase",
    holding(JSON.stringify(asked), {
      "A's account": a.key.address.slice(2),
      "A's phrase": a.phrase,
      "B's address": hisoB,
    }),
  );
  learns("other hosts", "asked for anything", [...new Set(seenElsewhere)]);

  say("\n-- what stays in the browser");
  const visits = [visitB1, visitA1, visitA2, visitB2, visitR];
  const privately = {
    "A's phrase": a.phrase,
    "B's phrase": b.phrase,
    "A's key": a.key.privateKey.slice(2),
    "B's address": hisoB,
    "A's payout address": a.out.slice(2),
    "a relayed call": relayed,
  };
  learns(
    "a copy of the storage",
    "readable private values",
    holding(JSON.stringify(visits.map((v) => v.stored)), privately),
  );
  learns(
    "the console",
    "private values",
    holding(consoleLines.join("\n"), privately),
  );
  learns(
    "progress events",
    "private values",
    holding(visits.flatMap((v) => v.told).join("\n"), privately),
  );
  learns(
    "error texts",
    "private values",
    holding(
      JSON.stringify(
        visits.flatMap((v) => v.answers.map((x) => x.refused ?? null)),
      ),
      privately,
    ),
  );
  const crossings = visits.flatMap((v) => v.crossed);
  learns(
    "worker messages",
    "a phrase anywhere but in the page's one `open`",
    crossings
      .filter(
        ([, m]) =>
          holding(m, { "A's phrase": a.phrase, "B's phrase": b.phrase })
            .length > 0 &&
          !m.includes('"name":"open"') &&
          !m.includes('"name":"cashOut"'),
      )
      .map(([way, m]) => `${way}, ${JSON.parse(m).error?.code ?? "no error"}`),
  );
  say(
    `stored rows: ${visitA2.stored.rows.length}; cached: ${JSON.stringify(visitA2.stored.cached)}; console lines: ${consoleLines.length}`,
  );
  if (process.env.REPORT)
    writeFileSync(
      process.env.REPORT,
      JSON.stringify(
        {
          heard,
          asked,
          marks,
          consoleLines,
          visits: visits.map(({ stored, told, answers }) => ({
            stored,
            told,
            answers,
          })),
        },
        (_, v) => (typeof v === "bigint" ? `${v}` : v),
        1,
      ),
    );
  if (failures.length > 0)
    throw new Error(
      `${failures.length} things were learned:\n  ${failures.join("\n  ")}`,
    );
  say("parties check: PASSED");
} catch (err) {
  console.error(`parties check: FAILED: ${err.message}`);
  code = 1;
} finally {
  await browser?.close();
  for (const s of servers) s.close();
  await fork?.stop();
}
process.exit(code);
