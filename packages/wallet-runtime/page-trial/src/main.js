import "./globals.js"; // not in the guide: without it the page ends at load in "Buffer is not defined"
import { BrowserProvider, formatUnits, parseUnits } from "ethers";
import { FakeWallet } from "@hisoka/wallet-runtime/fake";
import {
  clearRows,
  forgetPhrase,
  isPhrase,
  newPhrase,
  openPageWallet,
  savedPhrase,
} from "@hisoka/wallet-runtime/page";
import { installMetaMask } from "./metamask.js";

const $ = (id) => document.getElementById(id);
const trial = window.__trial ?? {};
if (trial.metamask) installMetaMask(trial.metamask);

/** The document's "Say" column, in its own words. */
const units = (value, symbol = "hUSD") =>
  formatUnits(value, wallet.tokens.find((t) => t.symbol === symbol).decimals);
const at = (unix) => new Date(1000 * Number(unix)).toISOString();
const SAY = {
  NO_ACCOUNT: () => "Connect an account first.",
  WRONG_NETWORK: () =>
    "Your account is on another network; switch to Sepolia. Nothing was sent.",
  DECLINED: () =>
    "Your account did not send it: declined, locked or busy with another window. Nothing was sent.",
  NO_GAS: () =>
    "Your account needs a little Sepolia ETH for the fee. Nothing was sent.",
  INSUFFICIENT_FUNDS: () => "Not enough.",
  ABOVE_LIMIT: ({ context: c }) =>
    c.limit === undefined
      ? "It changed while proving, ask again."
      : `Above the ${c.limit} limit; ${c.max === undefined ? "nothing" : units(c.max)} is what fits${c.limit === "daily" ? `; it opens again at ${at(c.nextWindowAt)}` : ""}.`,
  BAD_INPUT: ({ sentence }) => sentence,
  ACTION_OPEN: () => "Something is still on its way.",
  UNCONFIRMED: () => "It was sent and has not shown yet.",
  EARLIER_LANDED: () =>
    "The one you sent before has landed; nothing new was sent.",
  PROVER: () => "The proof was not made; try again. Nothing was sent.",
  ADDRESS_LIMIT: () => "Use an address you already gave out.",
  STORE_LOCKED: () =>
    "The wallet is open in another tab, or this browser keeps another wallet.",
  STORE_FAILED: () =>
    "This browser's storage is full or was cleared; free space and reload.",
  STORE_UNREADABLE: () => "The stored rows are damaged.",
  CHAIN_STATE: () =>
    "The public nodes are away or do not agree; try again in a minute.",
  NODE_INCOMPLETE: () =>
    "The public nodes are away or do not agree; try again in a minute.",
};
let wallet;
const steps = [];
const errors = [];
const results = [];
const show = (at) => {
  steps.push({ ...at, ms: Math.round(performance.now()) });
  $("progress").textContent = JSON.stringify(at);
};
const fail = (err) => {
  errors.push({
    code: err.code,
    name: err.name,
    message: err.message,
    sentence: err.sentence,
    context: err.context,
    isError: err instanceof Error,
  });
  $("error").textContent = (
    SAY[err.code] ??
    ((other) => `(anything else) ${other.sentence ?? other.message}`)
  )(err);
  $("switch").hidden = err.code !== "WRONG_NETWORK";
  if (err.code === "ACTION_OPEN" || err.code === "UNCONFIRMED")
    void watchPending();
};
const run = (name, act) => async (event) => {
  event?.preventDefault?.();
  $("error").textContent = "";
  $("result").textContent = `${name}...`;
  const from = performance.now();
  try {
    const got = await act();
    results.push({ name, got, ms: Math.round(performance.now() - from) });
    $("result").textContent =
      `${name} done: ${JSON.stringify(got, (_, v) => (typeof v === "bigint" ? String(v) : v))}`;
    return got;
  } catch (err) {
    fail(err);
    $("result").textContent = `${name} failed`;
    return undefined;
  } finally {
    $("progress").textContent = "";
  }
};

window.trialPage = { start, newPhrase, clearRows, forgetPhrase, savedPhrase };
const hUSD = (text) => parseUnits(text, 6);

async function watchPending() {
  for (;;) {
    const open = await wallet.pending();
    $("pending").textContent =
      open === null
        ? "nothing"
        : `${open.call} ${open.status} ${open.txHash ?? ""} ${open.expiresAt?.toISOString?.() ?? ""}`;
    $("sendPending").hidden = open?.status !== "waiting";
    if (open?.status !== "waiting") return;
    await new Promise((ok) => setTimeout(ok, 3000));
  }
}
const balances = run("balance", async () => {
  const { block, tokens, servedBy } = await wallet.balance();
  $("balances").textContent = tokens
    .map(
      (t) =>
        `${t.symbol}: ${formatUnits(t.total, t.decimals)} (${formatUnits(t.inOneTransaction, t.decimals)} in one transaction)`,
    )
    .join("\n");
  return { block, servedBy };
});
const connect = run("connect", async () => {
  await window.ethereum.request({ method: "eth_requestAccounts" });
  await wallet.connect(
    await new BrowserProvider(window.ethereum, "any").getSigner(),
  );
  $("account").textContent = `${wallet.account} (sends: ${wallet.spendsBy})`;
});

$("show").onclick = run("show phrase", async () => {
  $("phrase").textContent = trial.fake
    ? "(no phrase offline)"
    : await savedPhrase();
});
$("open").onsubmit = run("open phrase", async () => {
  // The guide's order: check the typed one, show the kept one, let the visitor confirm, close, forget, open.
  if (!isPhrase($("typed").value))
    throw Object.assign(new Error("those words are no phrase"), {
      code: "PAGE",
    });
  $("phrase").textContent = await savedPhrase();
  await wallet.close();
  await forgetPhrase();
  await start($("typed").value);
});
$("connect").onclick = connect;
$("switch").onclick = run("switch", () =>
  window.ethereum.request({
    method: "wallet_switchEthereumChain",
    params: [{ chainId: "0xaa36a7" }],
  }),
);
$("refresh").onclick = balances;
$("new").onclick = run(
  "new address",
  async () => ($("address").textContent = await wallet.newAddress()),
);
$("shield").onsubmit = run("shield", () =>
  wallet.shield("hUSD", hUSD($("shieldAmount").value)),
);
$("pay").onsubmit = run("pay", () =>
  wallet.pay("hUSD", hUSD($("payAmount").value), $("payTo").value),
);
$("cash").onsubmit = run("cash out", () =>
  wallet.cashOut("hUSD", hUSD($("cashAmount").value), $("cashTo").value),
);
$("sendPending").onclick = run("send pending", () => wallet.sendPending());
window.ethereum?.on?.("accountsChanged", (accounts) =>
  accounts.length ? connect() : wallet.connect(null),
);

async function start(phrase) {
  wallet = trial.fake
    ? new FakeWallet({ holds: { hUSD: 150_000_000n }, progress: show })
    : await openPageWallet({
        phrase,
        worker: new Worker(new URL("./wallet.worker.js", import.meta.url), {
          type: "module",
          name: JSON.stringify(trial.worker ?? {}),
        }),
        progress: show,
      });
  window.page = { wallet, steps, errors, results, openedAt: Date.now() };
  $("state").textContent = "open";
}
const opened = performance.now();
await run("open", async () => {
  const kept = trial.fake ? null : await savedPhrase();
  await start(kept ?? newPhrase());
  return { ms: Math.round(performance.now() - opened) };
})();
if (wallet) await watchPending();
window.ready = true;
