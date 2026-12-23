// Closing the transport as it starts must leave no hidden frame and no worker behind.
// Usage: node road/close.mjs   env: PORT (18906), ROAD_BROWSER
import { openBrowser, servePages } from "./serve.mjs";

const pages = await servePages({ port: Number(process.env.PORT ?? "18906") });
const browser = await openBrowser();
const tryClosing = async (after) => {
  const page = await (await browser.newContext()).newPage();
  await page.goto(`${pages.origin}/open.html`);
  await page.waitForFunction(() => window.openTransport);
  await page.evaluate(async (ms) => {
    const t = window.openTransport({
      mode: "nox",
      relayerUrl: null,
      rpcUrls: ["https://ethereum-sepolia-rpc.publicnode.com"],
    });
    if (ms) await new Promise((r) => setTimeout(r, ms));
    t.close();
  }, after);
  await page.waitForTimeout(6_000);
  const frames = await page.evaluate(
    () => document.querySelectorAll("iframe").length,
  );
  const workers = page.workers().length;
  const clean = frames === 0 && workers === 0;
  console.log(
    `${clean ? "PASS" : "FAIL"} closed after ${after} ms: ${frames} frames, ${workers} workers`,
  );
  return clean;
};
const all = await Promise.all([0, 20, 400].map(tryClosing));
await browser.close();
pages.close();
process.exit(all.every(Boolean) ? 0 : 1);
