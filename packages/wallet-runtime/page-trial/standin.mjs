// The guide's "Start offline today" and its two tables, held against FakeWallet. Runs in Node; needs a build.
// `real` in a claim is what the wallet does, from its source or from real.mjs; the case names say which call shows it.
import { FakeWallet } from "../dist/fake.js";

const E18 = 10n ** 18n;
const DEAD = "0x000000000000000000000000000000000000dEaD";
let wrong = 0;
const plain = (v) =>
  JSON.stringify(v, (_, x) => (typeof x === "bigint" ? `${x}n` : x));
const claim = (what, holds, got) => {
  if (!holds) wrong++;
  console.log(
    `${holds ? "HOLDS" : "WRONG"}  ${what}  | ${plain(got)?.slice(0, 420)}`,
  );
};
const said = (p) =>
  p.then(
    (ok) => ({ ok }),
    (e) => ({ code: e.code, sentence: e.sentence, context: e.context }),
  );
const make = (o = {}) => {
  const steps = [];
  const w = new FakeWallet({
    holds: { hUSD: 150_000_000n },
    stepMs: 1,
    progress: (at) =>
      steps.push([at.step, at.why ?? at.by].filter(Boolean).join(":")),
    ...o,
  });
  return { w, steps };
};
const CALLS = [
  "newAddress",
  "balance",
  "shield",
  "pay",
  "cashOut",
  "pending",
  "sendPending",
  "account",
  "spendsBy",
  "tokens",
  "close",
  "connect",
];
const missing = CALLS.filter((c) => !(c in new FakeWallet()));
claim("every call of the table", missing.length === 0, missing);

const own = (await said(new FakeWallet({ stepMs: 1 }).newAddress())).ok;
const TABLE = [
  "NO_ACCOUNT",
  "WRONG_NETWORK",
  "DECLINED",
  "NO_GAS",
  "INSUFFICIENT_FUNDS",
  "ABOVE_LIMIT",
  "BAD_INPUT",
  "ACTION_OPEN",
  "UNCONFIRMED",
  "EARLIER_LANDED",
  "PROVER",
  "ADDRESS_LIMIT",
  "STORE_LOCKED",
  "STORE_FAILED",
  "CHAIN_STATE",
  "NODE_INCOMPLETE",
  "CONFIG",
  "STORE_UNREADABLE",
];
for (const code of TABLE) {
  const { w } = make();
  w.fail(code);
  const got = await said(w.shield("hUSD", 1_000_000n));
  claim(`fail("${code}") ends shield in it`, got.code === code, got.context);
}
{
  const { w } = make();
  w.fail("DECLINED");
  const got = await said(w.shield("hUSD", 1_000_000n));
  claim(
    "err.sentence of a told failure is one a person can read",
    !/stand-in/.test(got.sentence),
    got.sentence,
  );
}
{
  const { w } = make();
  w.fail("CHAIN_STATE");
  const got = await said(w.balance());
  claim(
    'the "nodes are away" screen: balance() after fail("CHAIN_STATE")',
    got.code === "CHAIN_STATE",
    got,
  );
}
{
  const { w } = make();
  w.fail("ADDRESS_LIMIT");
  const got = await said(w.newAddress());
  claim(
    'newAddress() after fail("ADDRESS_LIMIT")',
    got.code === "ADDRESS_LIMIT",
    got.code ?? "an address",
  );
}
{
  const { w } = make();
  w.fail("UNCONFIRMED");
  const got = await said(w.pay("hUSD", 1_000_000n, own));
  const p = await w.pending();
  claim(
    'after fail("UNCONFIRMED") pending() says waiting, as the guide tells the page to show',
    p?.status === "waiting",
    { got, p },
  );
}
{
  const { w } = make();
  w.fail("EARLIER_LANDED");
  const got = await said(w.pay("hUSD", 1_000_000n, own));
  claim(
    "EARLIER_LANDED carries txHash, as the wallet's does",
    typeof got.context?.txHash === "string",
    got.context,
  );
}
{
  const { w } = make();
  w.leaveOpen();
  await said(w.pay("hUSD", 1_000_000n, own));
  const second = await said(w.pay("hUSD", 1_000_000n, own));
  claim(
    "ACTION_OPEN carries action, expiry and txHash, as the wallet's does",
    second.code === "ACTION_OPEN" && second.context.expiry !== undefined,
    second,
  );
}
{
  const { w, steps } = make({ spendsBy: "wallet", account: null });
  const got = await said(w.pay("hUSD", 1_000_000n, own));
  claim(
    "no account and no relayer: pay says NO_ACCOUNT (the wallet does)",
    got.code === "NO_ACCOUNT",
    { got, steps },
  );
  const out = await said(w.cashOut("hUSD", 1_000_000n, DEAD));
  claim(
    "no account and no relayer: cashOut says NO_ACCOUNT (the wallet does)",
    out.code === "NO_ACCOUNT",
    out,
  );
  w.leaveOpen();
  await said(w.pay("hUSD", 1_000_000n, own));
  const send = await said(w.sendPending());
  claim(
    "no account: sendPending says NO_ACCOUNT (the wallet does)",
    send.code === "NO_ACCOUNT",
    send,
  );
}
{
  const { w } = make();
  w.leaveOpen();
  await said(w.shield("hUSD", 1_000_000n));
  w.settle(true);
  const send = await said(w.sendPending());
  claim(
    "sendPending after the action landed says EARLIER_LANDED (the wallet does)",
    send.code === "EARLIER_LANDED",
    send,
  );
}
{
  const seen = new Set();
  const { w, steps } = make({ holds: { hUSD: 5_000_000_000n } });
  for (const run of [
    () => w.shield("hUSD", 1_000_000n),
    () => w.pay("hUSD", 4_000_000_000n, own),
    () => w.cashOut("hUSD", 1_000_000n, DEAD),
    () => w.newAddress(),
    () => w.balance(),
  ])
    await said(run());
  steps.forEach((s) => seen.add(s));
  const told = [
    "reading",
    "approving",
    "saving-root",
    "proving",
    "sending:wallet",
    "confirming",
    "preparing:restored",
    "preparing:merging",
    "preparing:gathering",
  ];
  claim(
    "every progress step of the guide can be seen offline",
    told.every((s) => seen.has(s)),
    { never: told.filter((s) => !seen.has(s)) },
  );
}
{
  const { w } = make({ holds: { hUSD: 5_000_000_000n } });
  const b = await w.balance();
  claim(
    "a wallet whose notes must be merged (inOneTransaction below total) can be shown",
    b.tokens.some((t) => t.inOneTransaction < t.total),
    b.tokens[0],
  );
  const queued = await said(w.cashOut("hUSD", 1_300_000_000n, DEAD));
  claim(
    'a cash out above the fast limit is "queued" with until (a Date) and payout',
    queued.ok?.status === "queued" &&
      queued.ok.until instanceof Date &&
      queued.ok.payout.id !== undefined,
    queued,
  );
}
{
  const { w } = make({ holds: { hETH: 5_000n * E18 } });
  const got = await said(w.shield("hETH", 900n * E18));
  claim(
    "a shield of 900 hETH is refused, as on the pool (see limits.mjs for its cap)",
    got.code === "ABOVE_LIMIT",
    got,
  );
}
{
  const { w } = make();
  const got = await said(w.pay("hUSD", 1_000_000n, `${own.slice(0, -4)}qqqq`));
  claim(
    "an address with a wrong ending is refused",
    got.code === "BAD_INPUT",
    got.code ?? "paid",
  );
}
{
  const { w } = make();
  const got = await said(w.shield("hUSD", 100n * 10n ** 6n * 5n));
  claim(
    "a shield is refused when the account holds too little (the wallet: INSUFFICIENT_FUNDS)",
    got.code === "INSUFFICIENT_FUNDS",
    got.code ?? "the account has no balance offline",
  );
}
{
  const { w } = make();
  const codes = [];
  for (let i = 0; i < 21; i++)
    codes.push((await said(w.newAddress())).code ?? "ok");
  claim(
    "20 addresses, then ADDRESS_LIMIT",
    codes.indexOf("ADDRESS_LIMIT") === 20,
    codes.at(-1),
  );
  w.receive("hUSD", 5_000_000n);
  claim(
    "receive() shows in the balance and frees addresses",
    (await w.balance()).tokens[0].total === 155_000_000n &&
      (await said(w.newAddress())).ok !== undefined,
  );
}
{
  const { w } = make();
  w.leaveOpen();
  await said(w.pay("hUSD", 1_000_000n, own));
  const [p1] = [await w.pending()];
  w.settle(true);
  const p2 = await w.pending();
  claim(
    "leaveOpen, pending waiting with expiresAt, settle(true), pending landed once",
    p1.status === "waiting" &&
      p1.expiresAt instanceof Date &&
      p2.status === "landed" &&
      (await w.pending()) === null,
    [p1, p2],
  );
}
{
  const { w } = make();
  const got = await said(
    Promise.all([
      w.pay("hUSD", 1_000_000n, own),
      w.pay("hUSD", 1_000_000n, own),
    ]),
  );
  claim("two calls together: ACTION_OPEN", got.code === "ACTION_OPEN", got);
}
{
  const w = new FakeWallet();
  claim(
    "spendsBy starts as the wallet's without a relayer",
    w.spendsBy === "wallet",
    w.spendsBy,
  );
}
console.log(`${wrong} claims do not hold`);
process.exit(wrong === 0 ? 0 : 1);
