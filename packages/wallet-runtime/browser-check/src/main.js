// The check page. `?check=<name>` runs one check and leaves its result on `window.result`; check.mjs drives it.
import "./globals.js";

const CHECKS = {
  prover: () => import("./prover.js"),
  store: () => import("./store.js"),
  page: () => import("./page.js"),
  live: () => import("./live.js"),
};

const query = new URLSearchParams(location.search);
const log = (line) => {
  document.getElementById("log").textContent += `\n${line}`;
};

window.result = (async () => {
  const load = CHECKS[query.get("check")];
  if (load === undefined) throw new Error(`no check ${query.get("check")}`);
  return (await load()).run(query, log);
})().then(
  (value) => ({ ok: true, value }),
  (err) => ({ ok: false, error: String(err?.stack ?? err) }),
);
