// The browser store, one step per page load: check.mjs strings the steps together across reloads, tabs and a killed tab.
import {
  BrowserStore,
  holdWallet,
  SealedStore,
  walletIdOf,
} from "@hisoka/wallet-runtime/browser";
import { SeedRoot } from "@hisoka/wallets/keys";

export const PHRASE =
  "legal winner thank year wave sausage worth useful legal winner thank yellow";
const NULLIFIER =
  "12345678901234567890123456789012345678901234567890123456789012345678901234567";
const PAYEE =
  "9876543210987654321098765432109876543210987654321098765432109876543210987654";
const ROWS = 50;

/** Every row and every key record of the database, as another script on the machine would read them. */
async function dump() {
  const db = await new Promise((ok, no) => {
    const r = indexedDB.open("howl-wallet");
    r.onsuccess = () => ok(r.result);
    r.onerror = () => no(r.error);
  });
  const out = [];
  for (const name of db.objectStoreNames) {
    const store = db.transaction(name).objectStore(name);
    const all = (r) => new Promise((ok) => (r.onsuccess = () => ok(r.result)));
    const [keys, values] = [
      await all(store.getAllKeys()),
      await all(db.transaction(name).objectStore(name).getAll()),
    ];
    for (const [i, v] of values.entries())
      out.push([
        name,
        keys[i],
        typeof v === "string"
          ? v
          : `${new TextDecoder("latin1").decode(v.sealed)} extractable ${v.key.extractable}`,
      ]);
  }
  db.close();
  return JSON.stringify(out);
}

const STEPS = {
  async write(plant) {
    const stateKey = await (await SeedRoot.fromMnemonic(PHRASE)).stateKey();
    const inner = await BrowserStore.open();
    const store = plant
      ? inner
      : await SealedStore.open(inner, await walletIdOf(stateKey), stateKey);
    await inner.savePhrase(PHRASE);
    await store.setMany([
      [`try:${NULLIFIER}:0:${PAYEE}`, "memo"],
      ["addresses", JSON.stringify({ given: 3, to: PAYEE })],
    ]);
    return dump();
  },
  async read() {
    const inner = await BrowserStore.open();
    const phrase = await inner.loadPhrase();
    const stateKey = await (await SeedRoot.fromMnemonic(phrase)).stateKey();
    const store = await SealedStore.open(
      inner,
      await walletIdOf(stateKey),
      stateKey,
    );
    return {
      phrase,
      attempt: await store.get(`try:${NULLIFIER}:0:${PAYEE}`),
      addresses: JSON.parse(await store.get("addresses")).given,
    };
  },
  async hold() {
    window.release = await holdWallet("wallet-one");
    return "held";
  },
  async second() {
    await (
      await holdWallet("wallet-two")
    )();
    return holdWallet("wallet-one").then(
      () => "both tabs hold it",
      (err) => err.code,
    );
  },
  async kill(plant) {
    const store = await BrowserStore.open();
    const rows = (value) =>
      Array.from({ length: ROWS }, (_, i) => [`kill-${i}`, value]);
    await store.setMany(rows("old"));
    const put = IDBObjectStore.prototype.put;
    let puts = 0;
    IDBObjectStore.prototype.put = function (...args) {
      const r = put.apply(this, args);
      if (++puts === ROWS / 2) {
        // Keeps this transaction open for good, so the tab dies inside it.
        const spin = () => (this.get("kill-0").onsuccess = spin);
        r.onsuccess = () => {
          spin();
          window.halfway = true;
        };
      }
      return r;
    };
    if (plant) for (const [k, v] of rows("new")) await store.set(k, v);
    else await store.setMany(rows("new"));
    return "not killed";
  },
  async after() {
    const store = await BrowserStore.open();
    const seen = { old: 0, new: 0 };
    for (let i = 0; i < ROWS; i++) seen[await store.get(`kill-${i}`)]++;
    return seen;
  },
};

export const run = (query) => STEPS[query.get("step")](query.has("plant"));
