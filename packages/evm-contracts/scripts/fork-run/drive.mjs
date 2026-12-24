// The browser half of the fork run: two visitors in headless Chromium on the page of ./page, each a page wallet in
// its worker proving with the browser prover.
//   visitors   A and B open their wallets; beside each a twin of the same phrase in a context of its own that reads
//              plain logs, where the visitor's reads go through Raven's node
//   shield     A shields from its own account
//   send       A pays B's fresh address through the relayer
//   withdraw   B cashes out to a fresh public address through the relayer
//   restore    both phrases opened once more in clean contexts
//   relayer-refusals  a withdraw of B's proven and kept back; a false amount, root and nullifier refused by the
//              relayer with the pool's error, then the honest call lands and an exact repeat is answered
//   pool-refusals     the same on a withdraw of A's without a relayer, each sent to the pool and mined
//   provenance every proof the pool or its keystore took in these steps left this run's browser prover
// After every action the acting and the receiving wallet are read both ways and must give one answer, the visitor's
// served by "raven".
// With FORK_RUN_WALLETS, the phrases the scripted wallets left with what each holds, it opens those instead:
//   scripted-restore  each phrase in a clean context through Raven's node, against what the script says it holds
// Run by scripts/rehearse-sepolia-fork.sh, which sets the environment.
import { createHash } from "node:crypto";
import {
  appendFileSync,
  createReadStream,
  existsSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { createServer } from "node:http";
import { createRequire } from "node:module";
import { loadavg, tmpdir } from "node:os";
import { dirname, extname, join, normalize } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { Interface, JsonRpcProvider, Wallet, getAddress } from "ethers";

class DriveError extends Error {
  name = "DriveError";
}

const need = (name) => {
  const value = process.env[name];
  if (!value)
    throw new DriveError(`set ${name}; rehearse-sepolia-fork.sh does`);
  return value;
};

const HERE = dirname(fileURLToPath(import.meta.url));
const PACKAGES = join(HERE, "../../..");
const RPC = need("FORK_RUN_RPC");
const RELAYER = need("FORK_RUN_RELAYER");
const RAVEN = need("FORK_RUN_RAVEN");
const DEAD = need("FORK_RUN_DEAD_URL");
const PAGE_PORT = Number(need("FORK_RUN_PAGE_PORT"));
const OUT = need("FORK_RUN_OUT");
const STEPS = need("FORK_RUN_STEPS");
const PLANT = process.env.PLANT ?? "";
const WALLETS = process.env.FORK_RUN_WALLETS ?? "";
const RAVEN_DIR = need("RAVEN_HOWL_DIR");
const SITE = need("PROVER_SITE");

/** What the visitors move, in whole tokens of the first token the page was built with. */
const AMOUNT = { shield: 100n, send: 30n, withdraw: 20n, held: 5n };
const ETH_FOR_GAS = 10n ** 18n;
/** How long the two readings of one wallet may take to show the block an action landed in. */
const SAME_ANSWER_MS = 90_000;
const RECEIPT_MS = 120_000;
/** The pool's answer to each false call. */
const REFUSALS = {
  amount: "InvalidProof",
  root: "InvalidRoot",
  nullifier: "InvalidProof",
};
const REPEAT = "NullifierAlreadySpent";
const TYPES = {
  ".html": "text/html",
  ".js": "text/javascript",
  ".json": "application/json",
  ".wasm": "application/wasm",
};

const fromTransport = createRequire(
  join(PACKAGES, "nox-transport/package.json"),
);
const { chromium } = fromTransport("playwright-core");
const vite = await import(
  pathToFileURL(
    join(
      dirname(fromTransport.resolve("vite/package.json")),
      "dist/node/index.js",
    ),
  ).href
);
const { howl } = await import(
  pathToFileURL(join(PACKAGES, "wallet-runtime/browser-check/howl.vite.js"))
    .href
);
const { POOL_STATEMENTS } = await import("@hisoka/wallet-runtime");

const artifact = (path) =>
  new Interface(
    JSON.parse(
      readFileSync(join(HERE, "../../artifacts/contracts", path), "utf8"),
    ).abi,
  );
const poolAbi = artifact("DarkPool.sol/DarkPool.json");
const keystoreAbi = artifact("keystore/Keystore.sol/Keystore.json");
const CHECKPOINT = poolAbi.getFunction("checkpoint").selector;
const erc20 = new Interface([
  "function balanceOf(address) view returns (uint256)",
  "function mint(address,uint256)",
]);

const local = JSON.parse(howl.define.__HOWL_LOCAL_POOL__);
if (local === null)
  throw new DriveError(
    "set HOWL_DEPLOYMENT, HOWL_LOCAL_RPC and HOWL_LOCAL_TOKENS to the fork's pool",
  );
const record = JSON.parse(local.deployment);
const POOL = getAddress(record.contracts.darkPool);
const KEYSTORE = getAddress(record.contracts.keystore);
const [TOKEN] = local.tokens;
const UNIT = 10n ** BigInt(TOKEN.decimals);
const chain = new JsonRpcProvider(RPC, undefined, {
  staticNetwork: true,
  cacheTimeout: -1,
});

const result = {
  plant: PLANT,
  token: TOKEN,
  visitors: {},
  actions: [],
  proofs: [],
  reads: [],
  refusals: [],
  restores: [],
  hosts: {},
  proverFiles: [],
};
const started = Date.now();
const say = (line) =>
  console.log(`[${((Date.now() - started) / 1000).toFixed(0)}s] ${line}`);
function check(label, got, want) {
  if (String(got) !== String(want))
    throw new DriveError(`${label}: got ${String(got)}, want ${String(want)}`);
  say(`  ok  ${label}: ${String(got)}`);
}
const pause = (ms) => new Promise((ok) => setTimeout(ok, ms));
const load = () => loadavg().map((x) => Number(x.toFixed(2)));

/** One named step with its own PASS or FAIL; the first FAIL ends the run. */
async function step(name, body) {
  const began = Date.now();
  const from = load();
  let failure = null;
  say(`-- ${name}`);
  try {
    await body();
  } catch (cause) {
    failure = cause instanceof Error ? cause : new DriveError(String(cause));
  }
  appendFileSync(
    STEPS,
    `${JSON.stringify({
      step: `browser/${name}`,
      result: failure === null ? "PASS" : "FAIL",
      seconds: Number(((Date.now() - began) / 1000).toFixed(1)),
      loadAtStart: from.join(" "),
      loadAtEnd: load().join(" "),
      ...(failure === null ? {} : { reason: failure.message }),
    })}\n`,
  );
  if (failure === null) {
    console.log(`PASS browser/${name}`);
    return;
  }
  console.log(`FAIL browser/${name}: ${failure.message}`);
  if (!(failure instanceof DriveError)) console.log(failure.stack);
  throw new DriveError(`browser/${name}`);
}

async function buildPage(outDir) {
  const pkg = (file) => join(RAVEN_DIR, file);
  await vite.build({
    root: join(HERE, "page"),
    configFile: false,
    logLevel: "error",
    define: howl.define,
    worker: howl.worker,
    resolve: {
      dedupe: ["ethers"],
      alias: [
        ...howl.resolve.alias,
        {
          find: "@hisoka/nox-transport",
          replacement: join(PACKAGES, "nox-transport/dist/index.js"),
        },
        {
          find: "@hisoka-io/raven-howl-client",
          replacement: pkg("sdk/dist/index.js"),
        },
        {
          find: "@hisoka-io/howl-client-wasm-web",
          replacement: pkg("client-wasm/pkg-web/howl_client_wasm.js"),
        },
      ],
    },
    build: { target: "esnext", outDir, emptyOutDir: true },
  });
}

/** The page, the prover's files under /prover and Raven's client program, with the two isolation headers. */
async function servePages(dist) {
  const asked = [];
  const server = createServer((request, response) => {
    const path = normalize(new URL(request.url, "http://x").pathname).replace(
      /^\/$/,
      "/index.html",
    );
    const file = path.startsWith("/prover/")
      ? join(SITE, path.slice("/prover/".length))
      : path === "/raven/howl_client_wasm_bg.wasm"
        ? join(RAVEN_DIR, "client-wasm/pkg-web/howl_client_wasm_bg.wasm")
        : join(dist, path);
    if (path.includes("..") || !existsSync(file) || !statSync(file).isFile()) {
      response.writeHead(404).end();
      return;
    }
    asked.push(path);
    response.writeHead(200, {
      "content-type": TYPES[extname(file)] ?? "application/octet-stream",
      "cross-origin-opener-policy": "same-origin",
      "cross-origin-embedder-policy": "require-corp",
      "cache-control": "no-store",
    });
    createReadStream(file).pipe(response);
  });
  await new Promise((ok) => server.listen(PAGE_PORT, "127.0.0.1", ok));
  return {
    origin: `http://127.0.0.1:${PAGE_PORT}`,
    asked,
    close: () => {
      server.closeAllConnections();
      server.close();
    },
  };
}

async function receipt(hash) {
  for (
    const end = Date.now() + RECEIPT_MS;
    Date.now() < end;
    await pause(500)
  ) {
    const found = await chain.getTransactionReceipt(hash);
    if (found !== null) return found;
  }
  throw new DriveError(`no receipt for ${hash} in ${RECEIPT_MS} ms`);
}
const balanceOf = async (who, token = TOKEN.address) =>
  BigInt(
    await chain.call({
      to: token,
      data: erc20.encodeFunctionData("balanceOf", [who]),
    }),
  );

/** The pool error a mined transaction reverted with, from its own trace. */
async function minedError(hash) {
  const trace = await chain.send("debug_traceTransaction", [
    hash,
    { tracer: "callTracer" },
  ]);
  try {
    return (
      poolAbi.parseError(trace.output ?? "0x")?.name ?? "no error of the pool"
    );
  } catch {
    return `no error of the pool (${trace.error ?? "no reason"})`;
  }
}

/** How many visitors' calls `relayer` has had mined after block `after`. The checkpoints it saves on a timer of its own
 *  are none; the count waits until nothing it sent is still open. */
async function relayedAfter(relayer, after) {
  for (const end = Date.now() + RECEIPT_MS; ; await pause(500)) {
    const [mined, sent] = await Promise.all([
      chain.getTransactionCount(relayer, "latest"),
      chain.getTransactionCount(relayer, "pending"),
    ]);
    if (mined === sent) break;
    if (Date.now() > end)
      throw new DriveError(
        `the relayer's transactions are not mined after ${RECEIPT_MS} ms`,
      );
  }
  const head = await chain.getBlockNumber();
  let relayed = 0;
  for (let n = after + 1; n <= head; n++) {
    const block = await chain.getBlock(n, true);
    relayed += block.prefetchedTransactions.filter(
      (tx) => tx.from === relayer && tx.data !== CHECKPOINT,
    ).length;
  }
  return relayed;
}

class Visitor {
  constructor(name, context, page, opened, setup) {
    Object.assign(this, { name, context, page, opened, setup });
  }

  static async open(browser, origin, name, setup) {
    const context = await browser.newContext();
    const hosts = (result.hosts[name] = {});
    context.on("request", (request) => {
      const { host } = new URL(request.url());
      hosts[host] = (hosts[host] ?? 0) + 1;
    });
    const page = await context.newPage();
    const errors = [];
    page.on("pageerror", (e) => errors.push(e.message));
    await page.goto(origin);
    await page.waitForFunction(() => "forkRun" in globalThis, undefined, {
      timeout: 60_000,
    });
    const opened = await page.evaluate(
      (s) => globalThis.forkRun.open(s),
      setup,
    );
    if (errors.length > 0)
      throw new DriveError(`${name}'s page: ${errors.join(" | ")}`);
    check(`${name}'s page is cross-origin isolated`, opened.isolated, true);
    return new Visitor(name, context, page, opened, setup);
  }

  /** One wallet call: its answer, or a DriveError naming the wallet's own error. */
  async call(name, ...args) {
    const answer = await this.attempt(name, ...args);
    if (answer.error !== undefined)
      throw new DriveError(
        `${this.name}.${name}: ${answer.error.code} ${answer.error.message}`,
      );
    return answer.ok;
  }

  attempt(name, ...args) {
    return this.page.evaluate(
      ([call, given]) => globalThis.forkRun.call(call, ...given),
      [name, args.map((a) => (typeof a === "bigint" ? a.toString() : a))],
    );
  }

  hold(where, on) {
    return this.page.evaluate(
      ([w, o]) => globalThis.forkRun.hold(w, o),
      [where, on],
    );
  }

  records() {
    return this.page.evaluate(() => globalThis.forkRun.records());
  }

  async held() {
    return (await this.records()).held;
  }

  async close() {
    await this.page
      .evaluate(() => globalThis.forkRun.close())
      .catch(() => undefined);
    await this.context.close();
  }
}

/** Proofs this run's browser prover returned, by the SHA-256 of their bytes. */
const madeInBrowser = new Map();
async function collectProofs(visitors) {
  for (const visitor of visitors) {
    const { proofs } = await visitor.records();
    for (const proof of proofs) {
      if (madeInBrowser.has(proof.sha256)) continue;
      madeInBrowser.set(proof.sha256, { ...proof, visitor: visitor.name });
      result.proofs.push({
        ...proof,
        visitor: visitor.name,
        loadWhenRead: load(),
      });
    }
  }
}

const tokensOf = (balance) =>
  JSON.stringify(
    balance.tokens.map((t) => [t.symbol, t.total, t.inOneTransaction]),
  );

/** Reads one wallet through Raven and its twin from plain logs until both show `block`, and holds them to one answer. */
async function sameBothWays(label, visitor, twin, block) {
  let through;
  let plain;
  for (const end = Date.now() + SAME_ANSWER_MS; ; await pause(1_000)) {
    const start = Date.now();
    through = await visitor.call("balance");
    const between = Date.now();
    plain = await twin.call("balance");
    through.ms = between - start;
    plain.ms = Date.now() - between;
    if (through.block >= block && plain.block >= block) break;
    if (through.servedBy !== "raven") break;
    if (Date.now() > end)
      throw new DriveError(
        `${label}: block ${block} not read after ${SAME_ANSWER_MS} ms (raven at ${through.block}, logs at ${plain.block})`,
      );
  }
  const { exchanges } = await visitor.records();
  result.reads.push({
    wallet: visitor.name,
    after: label,
    raven: {
      servedBy: through.servedBy,
      servedReason: through.servedReason ?? null,
      block: through.block,
      ms: through.ms,
      exchangesSoFar: exchanges.length,
    },
    logs: { servedBy: plain.servedBy, block: plain.block, ms: plain.ms },
    tokens: JSON.parse(tokensOf(through)),
  });
  check(
    `${label}: ${visitor.name} is served by`,
    `${through.servedBy}${through.servedReason ? ` (${through.servedReason})` : ""}`,
    "raven",
  );
  check(
    `${label}: ${visitor.name}'s twin is served by`,
    plain.servedBy,
    "logs",
  );
  check(
    `${label}: ${visitor.name} read both ways`,
    tokensOf(through),
    tokensOf(plain),
  );
  check(
    `${label}: the node answered ${visitor.name}'s wallet`,
    exchanges.length > 0 && exchanges.every((e) => e.status === 200),
    true,
  );
  return through;
}

const holds = (balance) =>
  BigInt(balance.tokens.find((t) => t.address === TOKEN.address).total);

/** Records an action the wallet reports as sent and returns its receipt. */
async function landed(name, visitor, sent, ms) {
  const found = await receipt(sent.txHash);
  check(`${name}: status`, found.status, 1);
  result.actions.push({
    action: name,
    visitor: visitor.name,
    txHash: sent.txHash,
    from: found.from,
    blockNumber: found.blockNumber,
    gasUsed: found.gasUsed.toString(),
    walletTransactions: sent.transactions,
    ms: Math.round(ms),
    load: load(),
  });
  return found;
}

/** Every proof in a call the pool or its keystore took from `fromBlock` on must be one this run's browser made. */
async function provenance(fromBlock, visitors) {
  await collectProofs(visitors);
  const logs = await chain.getLogs({
    address: [POOL, KEYSTORE],
    fromBlock,
    toBlock: "latest",
  });
  let proofs = 0;
  for (const hash of new Set(logs.map((l) => l.transactionHash))) {
    const tx = await chain.getTransaction(hash);
    const abi = getAddress(tx.to ?? POOL) === KEYSTORE ? keystoreAbi : poolAbi;
    let call;
    try {
      call = abi.parseTransaction({ data: tx.data });
    } catch {
      call = null;
    }
    if (call === null) continue;
    for (const [i, input] of call.fragment.inputs.entries()) {
      if (input.type !== "bytes" || !/proof/i.test(input.name)) continue;
      const sha = createHash("sha256")
        .update(Buffer.from(call.args[i].slice(2), "hex"))
        .digest("hex");
      const made = madeInBrowser.get(sha);
      if (made === undefined)
        throw new DriveError(
          `the ${call.name} in ${hash} carries a proof this run's browser prover did not make`,
        );
      proofs += 1;
    }
  }
  return proofs;
}

/** `data` of a withdraw with statement word `at` raised by one. */
function raised(data, at) {
  const call = poolAbi.parseTransaction({ data });
  const args = call.args.toArray();
  const words = [...args[1]];
  words[at] = `0x${(BigInt(words[at]) + 1n).toString(16).padStart(64, "0")}`;
  return poolAbi.encodeFunctionData(call.name, [
    args[0],
    words,
    ...args.slice(2),
  ]);
}

const WITHDRAW = poolAbi.getFunction(
  POOL_STATEMENTS.withdraw.entrypoint,
).selector;
const [NULLIFIER_AT] = POOL_STATEMENTS.withdraw.nullifiers;
/** packages/wallets/src/tx/statement.ts: a withdraw's words run [recipient, value, nullifier, root] after the prefix. */
const WORD = {
  amount: NULLIFIER_AT - 1,
  nullifier: NULLIFIER_AT,
  root: NULLIFIER_AT + 1,
};

/** The withdraw a wallet proved and did not send, checked to be the one asked for. */
function heldWithdraw(calls, amount, payee) {
  const withdraws = calls.filter(
    (c) =>
      getAddress(c.to) === POOL &&
      poolAbi.parseTransaction({ data: c.data })?.name === "withdraw",
  );
  check("withdraws kept back", withdraws.length, 1);
  const words = poolAbi.parseTransaction({ data: withdraws[0].data }).args[1];
  check("its amount word", BigInt(words[WORD.amount]), amount);
  check(
    "its recipient word",
    getAddress(`0x${words[WORD.amount - 1].slice(-40)}`),
    payee,
  );
  return withdraws[0];
}

async function relayerSays(call) {
  const response = await fetch(`${RELAYER}/v1/submit`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(call),
  });
  return { status: response.status, ...(await response.json()) };
}

/** The page built and served, and the browser that opens it. */
async function openStage(dist, stage) {
  await buildPage(dist);
  stage.pages = await servePages(dist);
  stage.browser = await chromium.launch({
    headless: true,
    executablePath: need("CHROMIUM"),
  });
  result.chromium = stage.browser.version();
  say(
    `  page built and served on ${stage.pages.origin}; Chromium ${result.chromium}`,
  );
}

async function closeStage(dist, stage, open) {
  for (const visitor of open) await visitor.close().catch(() => undefined);
  await stage.browser?.close();
  stage.pages?.close();
  rmSync(dist, { recursive: true, force: true });
  writeFileSync(OUT, `${JSON.stringify(result, null, 2)}\n`);
}

/** A restored wallet's balance, once it has read `block`. */
async function restoredBalance(wallet, block) {
  for (const end = Date.now() + SAME_ANSWER_MS; ; await pause(1_000)) {
    const balance = await wallet.call("balance");
    if (balance.block >= block || balance.servedBy !== "raven") return balance;
    if (Date.now() > end)
      throw new DriveError(
        `${wallet.name}: block ${block} not read after ${SAME_ANSWER_MS} ms (at ${balance.block})`,
      );
  }
}

/** Opens the scripted wallets' phrases, one clean context each. */
async function restoreScripted() {
  const dist = mkdtempSync(join(tmpdir(), "howl-fork-run-page-"));
  const { wallets } = JSON.parse(readFileSync(WALLETS, "utf8"));
  const stage = {};
  const open = [];
  try {
    await step("scripted-restore", async () => {
      await openStage(dist, stage);
      const chainId = Number((await chain.getNetwork()).chainId);
      const block = await chain.getBlockNumber();
      check("scripted wallets to restore", wallets.length > 0, true);
      for (const { name, phrase, holds: want } of wallets) {
        const wallet = await Visitor.open(
          stage.browser,
          stage.pages.origin,
          `${name}-restored`,
          {
            rpc: RPC,
            relayer: null,
            raven: RAVEN,
            chainId,
            phrase,
            accountKey: Wallet.createRandom().privateKey,
            plant: PLANT,
          },
        );
        open.push(wallet);
        const balance = await restoredBalance(wallet, block);
        result.restores.push({
          wallet: name,
          servedBy: balance.servedBy,
          block: balance.block,
          tokens: JSON.parse(tokensOf(balance)),
        });
        check(
          `${name} restored from its phrase in a clean context is served by`,
          balance.servedBy,
          "raven",
        );
        for (const [address, amount] of Object.entries(want))
          check(
            `${name} restored holds of ${address}`,
            balance.tokens.find((t) => t.address === address)?.total,
            amount,
          );
        open.pop();
        await wallet.close();
      }
    });
  } finally {
    await closeStage(dist, stage, open);
  }
}

async function main() {
  if (PLANT !== "native" && process.env.HOWL_CIRCOM_PROVER !== undefined)
    throw new DriveError(
      "the browser steps run without a native prover in reach: unset HOWL_CIRCOM_PROVER",
    );
  const dist = mkdtempSync(join(tmpdir(), "howl-fork-run-page-"));
  const stage = {};
  const open = [];
  try {
    const info = await (await fetch(`${RELAYER}/v1/info`)).json();
    const relayer = getAddress(info.relayer);
    check("the relayer serves this pool", getAddress(info.pool), POOL);
    const [minter] = await chain.send("eth_accounts", []);
    const keys = { A: Wallet.createRandom(), B: Wallet.createRandom() };
    const phrases = {
      A: Wallet.createRandom().mnemonic.phrase,
      B: Wallet.createRandom().mnemonic.phrase,
    };
    const fromBlock = await chain.getBlockNumber();
    const chainId = Number((await chain.getNetwork()).chainId);
    let A;
    let B;
    let twinA;
    let twinB;
    const setup = (who, over = {}) => ({
      rpc: RPC,
      relayer: RELAYER,
      raven: PLANT === "raven" ? DEAD : RAVEN,
      chainId,
      phrase: phrases[who],
      accountKey: keys[who].privateKey,
      plant: PLANT,
      ...over,
    });
    const visitor = async (name, who, over) => {
      const opened = await Visitor.open(
        stage.browser,
        stage.pages.origin,
        name,
        setup(who, over),
      );
      open.push(opened);
      return opened;
    };

    await step("page", () => openStage(dist, stage));

    await step("visitors", async () => {
      for (const who of ["A", "B"]) {
        await chain.send("anvil_setBalance", [
          keys[who].address,
          `0x${ETH_FOR_GAS.toString(16)}`,
        ]);
        result.visitors[who] = { account: keys[who].address };
      }
      const mint = await chain.send("eth_sendTransaction", [
        {
          from: minter,
          to: TOKEN.address,
          data: erc20.encodeFunctionData("mint", [
            keys.A.address,
            AMOUNT.shield * UNIT,
          ]),
        },
      ]);
      check(
        "test money minted to A's account: status",
        (await receipt(mint)).status,
        1,
      );
      A = await visitor("A", "A");
      twinA = await visitor("A-logs", "A", { raven: null });
      B = await visitor("B", "B");
      twinB = await visitor("B-logs", "B", { raven: null });
      check("A's spends are sent by", A.opened.spendsBy, "relayer");
      const head = await chain.getBlockNumber();
      check("A holds", holds(await sameBothWays("opened", A, twinA, head)), 0n);
      check("B holds", holds(await sameBothWays("opened", B, twinB, head)), 0n);
    });

    let nonceAfterShield;
    await step("shield", async () => {
      if (PLANT === "native") await shieldNatively(phrases.A, keys.A);
      else {
        const before = await balanceOf(POOL);
        const start = Date.now();
        const sent = await A.call("shield", TOKEN.symbol, AMOUNT.shield * UNIT);
        const found = await landed("shield", A, sent, Date.now() - start);
        check("the shield's sender is A's account", found.from, keys.A.address);
        check(
          "the pool took",
          (await balanceOf(POOL)) - before,
          AMOUNT.shield * UNIT,
        );
      }
      const head = await chain.getBlockNumber();
      check(
        "proofs traced to the browser",
        (await provenance(fromBlock, open)) > 0,
        true,
      );
      check(
        "A holds",
        holds(await sameBothWays("shield", A, twinA, head)),
        AMOUNT.shield * UNIT,
      );
      nonceAfterShield = await chain.getTransactionCount(keys.A.address);
    });

    await step("send", async () => {
      const to = await B.call("newAddress");
      const before = await balanceOf(POOL);
      const start = Date.now();
      const sent = await A.call("pay", TOKEN.symbol, AMOUNT.send * UNIT, to);
      const found = await landed("send", A, sent, Date.now() - start);
      check("the send's sender is the relayer", found.from, relayer);
      check(
        "the pool's balance moved by",
        (await balanceOf(POOL)) - before,
        0n,
      );
      check(
        "A holds",
        holds(await sameBothWays("send", A, twinA, found.blockNumber)),
        (AMOUNT.shield - AMOUNT.send) * UNIT,
      );
      check(
        "B holds",
        holds(await sameBothWays("send", B, twinB, found.blockNumber)),
        AMOUNT.send * UNIT,
      );
      check(
        "A's account sent nothing after the shield",
        await chain.getTransactionCount(keys.A.address),
        nonceAfterShield,
      );
    });

    await step("withdraw", async () => {
      const payee = Wallet.createRandom().address;
      const start = Date.now();
      const sent = await B.call(
        "cashOut",
        TOKEN.symbol,
        AMOUNT.withdraw * UNIT,
        payee,
      );
      const found = await landed("withdraw", B, sent, Date.now() - start);
      check("the withdraw's sender is the relayer", found.from, relayer);
      check("the withdraw was", sent.status, "paid");
      check("the payee got", await balanceOf(payee), AMOUNT.withdraw * UNIT);
      check(
        "B holds",
        holds(await sameBothWays("withdraw", B, twinB, found.blockNumber)),
        (AMOUNT.send - AMOUNT.withdraw) * UNIT,
      );
      check(
        "B's account sent nothing",
        await chain.getTransactionCount(keys.B.address),
        0,
      );
    });

    await step("restore", async () => {
      for (const [who, live] of [
        ["A", A],
        ["B", B],
      ]) {
        const before = await live.call("balance");
        const again = await visitor(`${who}-restored`, who);
        const after = await restoredBalance(again, before.block);
        result.restores.push({
          wallet: who,
          servedBy: after.servedBy,
          block: after.block,
          tokens: JSON.parse(tokensOf(after)),
        });
        check(
          `${who} restored from its phrase in a clean context is served by`,
          after.servedBy,
          "raven",
        );
        check(
          `${who} restored holds what it held`,
          tokensOf(after),
          tokensOf(before),
        );
        check(
          `${who} restored has nothing open`,
          JSON.stringify(await again.call("pending")),
          "null",
        );
        open.splice(open.indexOf(again), 1);
        await again.close();
      }
    });

    await step("relayer-refusals", async () => {
      const payee = Wallet.createRandom().address;
      const amount = AMOUNT.held * UNIT;
      await B.hold("relayer", WITHDRAW);
      const kept = await B.attempt("cashOut", TOKEN.symbol, amount, payee);
      await B.hold("relayer", null);
      result.refusals.push({
        through: "kept from the relayer",
        walletSaid: kept.error ?? null,
      });
      check(
        "the wallet says of the kept withdraw",
        kept.error === undefined ? "sent" : "not sent",
        "not sent",
      );
      const honest = heldWithdraw(await B.held(), amount, payee);
      await collectProofs([B]);
      const pool = await balanceOf(POOL);
      const before = await chain.getBlockNumber();
      for (const [what, name] of Object.entries(REFUSALS)) {
        const said = await relayerSays({
          to: honest.to,
          data: raised(honest.data, WORD[what]),
        });
        result.refusals.push({
          through: "relayer",
          false: what,
          httpStatus: said.status,
          error: said.error,
        });
        check(`a false ${what} through the relayer`, said.error, name);
      }
      check(
        "the relayer sent nothing for the three",
        await relayedAfter(relayer, before),
        0,
      );
      check("the pool's balance after the three", await balanceOf(POOL), pool);
      const sent = await relayerSays(honest);
      check(
        "the honest withdraw through the relayer",
        sent.error ?? "taken",
        "taken",
      );
      const found = await landed(
        "withdraw after three refusals",
        B,
        { txHash: sent.txHash, transactions: 1 },
        0,
      );
      check("its sender is the relayer", found.from, relayer);
      check("the payee got", await balanceOf(payee), amount);
      const repeat = await relayerSays(honest);
      result.refusals.push({
        through: "relayer",
        false: "repeat",
        httpStatus: repeat.status,
        txHash: repeat.txHash,
      });
      check(
        "the exact repeat through the relayer is answered with the first transaction",
        repeat.txHash,
        sent.txHash,
      );
      check(
        "the relayer sent the honest withdraw once and nothing for the repeat",
        await relayedAfter(relayer, before),
        1,
      );
      let replayed = "passes";
      try {
        await chain.call({ from: relayer, to: honest.to, data: honest.data });
      } catch (cause) {
        replayed =
          poolAbi.parseError(cause.data ?? cause.info?.error?.data ?? "0x")
            ?.name ?? "no error of the pool";
      }
      result.refusals.push({
        through: "call as the relayer",
        false: "repeat",
        error: replayed,
      });
      check(
        "the exact repeat, called on the pool as the relayer",
        replayed,
        REPEAT,
      );
      const after = await B.call("pending");
      result.refusals.push({
        through: "kept from the relayer",
        walletSaysAfterwards: after,
      });
      check(
        "B's wallet says of the kept withdraw, once it has landed",
        after?.status ?? "nothing open",
        "landed",
      );
      check(
        "B holds",
        holds(
          await sameBothWays("relayer refusals", B, twinB, found.blockNumber),
        ),
        (AMOUNT.send - AMOUNT.withdraw - AMOUNT.held) * UNIT,
      );
    });

    await step("pool-refusals", async () => {
      const payee = Wallet.createRandom().address;
      const amount = AMOUNT.held * UNIT;
      const own = await visitor("A-own-account", "A", { relayer: null });
      check(
        "without a relayer A's spends are sent by",
        own.opened.spendsBy,
        "wallet",
      );
      await own.call("balance");
      await own.hold("account", WITHDRAW);
      const kept = await own.attempt("cashOut", TOKEN.symbol, amount, payee);
      await own.hold("account", null);
      result.refusals.push({
        through: "kept from the pool",
        walletSaid: kept.error ?? null,
      });
      check(
        "the wallet says of the kept withdraw",
        kept.error === undefined ? "sent" : "not sent",
        "not sent",
      );
      const honest = heldWithdraw(await own.held(), amount, payee);
      await collectProofs([own]);
      const account = keys.A.connect(chain);
      const gasLimit =
        ((await chain.estimateGas({ from: account.address, ...honest })) * 3n) /
        2n;
      const mine = async (data) =>
        receipt(
          (await account.sendTransaction({ to: honest.to, data, gasLimit }))
            .hash,
        );
      const pool = await balanceOf(POOL);
      for (const [what, name] of Object.entries(REFUSALS)) {
        const found = await mine(raised(honest.data, WORD[what]));
        const error = await minedError(found.hash);
        result.refusals.push({
          through: "pool",
          false: what,
          txHash: found.hash,
          status: found.status,
          gasUsed: found.gasUsed.toString(),
          error,
        });
        check(`a false ${what} sent to the pool: status`, found.status, 0);
        check(`a false ${what} sent to the pool`, error, name);
      }
      check("the pool's balance after the three", await balanceOf(POOL), pool);
      const found = await mine(honest.data);
      check("the honest withdraw sent to the pool: status", found.status, 1);
      result.actions.push({
        action: "withdraw after three refusals, own account",
        visitor: "A",
        txHash: found.hash,
        from: found.from,
        blockNumber: found.blockNumber,
        gasUsed: found.gasUsed.toString(),
        load: load(),
      });
      check("the payee got", await balanceOf(payee), amount);
      const repeat = await mine(honest.data);
      const error = await minedError(repeat.hash);
      result.refusals.push({
        through: "pool",
        false: "repeat",
        txHash: repeat.hash,
        status: repeat.status,
        gasUsed: repeat.gasUsed.toString(),
        error,
      });
      check("the exact repeat sent to the pool: status", repeat.status, 0);
      check("the exact repeat sent to the pool", error, REPEAT);
      check("the pool paid once", pool - (await balanceOf(POOL)), amount);
      check(
        "A holds",
        holds(
          await sameBothWays("pool refusals", A, twinA, repeat.blockNumber),
        ),
        (AMOUNT.shield - AMOUNT.send - AMOUNT.held) * UNIT,
      );
    });

    await step("provenance", async () => {
      const proofs = await provenance(fromBlock, open);
      result.proverFiles = [
        ...new Set(stage.pages.asked.filter((p) => p.startsWith("/prover/"))),
      ];
      for (const circuit of new Set(result.proofs.map((p) => p.circuit)))
        check(
          `the browser fetched the ${circuit} key`,
          result.proverFiles.some((p) => p.includes(`/${circuit}.`)),
          true,
        );
      check(
        "every proof was reported verified by the prover",
        result.proofs.every((p) => p.verified),
        true,
      );
      check(
        "the browser fetched the prover's program",
        result.proverFiles.some((p) => p.endsWith(".wasm")),
        true,
      );
      say(
        `  ${proofs} proofs in the pool's and the keystore's calls, each made by the browser prover`,
      );
      result.provenProofs = proofs;
      // A page's own data and blob addresses have no host.
      const here = new Set(
        [stage.pages.origin, RPC, RELAYER, RAVEN].map(
          (url) => new URL(url).host,
        ),
      ).add("");
      const node = new URL(RAVEN).host;
      for (const [name, hosts] of Object.entries(result.hosts)) {
        check(
          `hosts ${name}'s page asked beside the page, the fork, the relayer and Raven's node`,
          Object.keys(hosts).filter((host) => !here.has(host)).length,
          0,
        );
        check(
          `${name}'s page asked Raven's node`,
          (hosts[node] ?? 0) > 0,
          !name.endsWith("-logs"),
        );
      }
      for (const who of ["A", "B"]) {
        result.visitors[who].held = holds(
          await (who === "A" ? A : B).call("balance"),
        ).toString();
      }
      result.relayer = relayer;
      result.blocks = { from: fromBlock, to: await chain.getBlockNumber() };
    });
  } finally {
    await closeStage(dist, stage, open);
  }
}

/** PLANT=native: A's shield made by a wallet in this process with the native prover, in place of the page's. */
async function shieldNatively(phrase, key) {
  const prover = await import("@hisoka/prover");
  const { HowlClient, poolConfigFromJson } =
    await import("@hisoka/wallet-runtime/client");
  const { SeedRoot } = await import("@hisoka/wallets/keys");
  const client = await HowlClient.open({
    provider: chain,
    signer: key.connect(chain),
    config: poolConfigFromJson(local.deployment),
    seed: await SeedRoot.fromMnemonic(phrase),
    prover: {
      runsOn: "device",
      deposit: prover.proveDeposit,
      transfer: prover.proveTransfer,
      split: prover.proveSplit,
      join: prover.proveJoin,
      withdraw: prover.proveWithdraw,
      keystoreRegister: prover.proveKeystoreRegister,
    },
    logSpan: 50_000,
    receiptPollMs: 500,
    receiptTimeoutMs: RECEIPT_MS,
    log: () => undefined,
  });
  await client.deposit(TOKEN.address, AMOUNT.shield * UNIT);
}

(WALLETS === "" ? main() : restoreScripted()).then(
  () => {
    console.log(`BROWSER PASSED; ${OUT}`);
    process.exit(0);
  },
  (cause) => {
    console.log(
      `BROWSER FAILED: ${cause instanceof Error ? cause.message : String(cause)}`,
    );
    if (!(cause instanceof DriveError)) console.log(cause?.stack);
    process.exit(1);
  },
);
