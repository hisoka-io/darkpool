// Breaks the road one part at a time and checks what the page is told: a clear status within 20 s of asking, and no
// request that leaves the page directly. Usage: node road/break.mjs [case ...]   env: PORT (18905), RELAYER
import { RPC_URL, runPage, servePages } from "./serve.mjs";

const pages = await servePages({ port: Number(process.env.PORT ?? "18905") });
const expect = {
  "no-entry": (s) => s.network === "no-entry",
  "rpc-refuses": (s) => s.rpc === "refusing" || s.rpc === "unreachable",
  "relayer-gone": (s) => s.relayer === "unreachable",
};
const names = process.argv.slice(2);
const run = async (name) => {
  const query = new URLSearchParams({
    case: name,
    rpc: RPC_URL,
    refusing: process.env.REFUSING ?? "https://rpc.ankr.com/eth_sepolia",
    relayer: process.env.RELAYER ?? "https://relay-sepolia.hisoka.io",
    pool: "0x17621323035148285F78638da2E28312f92D6250",
  });
  const { result, hosts } = await runPage(
    `${pages.origin}/break.html?${query}`,
    "breakResult",
    150_000,
  );
  const told = result.feed?.find(expect[name]);
  const from = name === "no-entry" ? 0 : result.askedAt;
  const direct = Object.keys(hosts).filter((h) => !pages.origin.endsWith(h));
  const ok = told && told.ms - from <= 20_500 && direct.length === 0;
  console.log(
    `${ok ? "PASS" : "FAIL"} ${name}: ${told ? `told after ${((told.ms - from) / 1000).toFixed(1)} s` : "never told"}, ended after ${((result.endedAt - result.askedAt) / 1000).toFixed(1)} s, direct hosts ${direct.length}`,
  );
  console.log(`     ${JSON.stringify(result.end ?? result).slice(0, 260)}`);
  if (!ok || process.env.VERBOSE) console.log(JSON.stringify(result.feed));
  return Boolean(ok);
};
const all = await Promise.all(
  (names.length ? names : Object.keys(expect)).map(run),
);
pages.close();
process.exit(all.every(Boolean) ? 0 : 1);
