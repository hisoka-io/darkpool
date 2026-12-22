// Shared by the checks: a static server with or without the isolation headers, a browser, and one line per claim.
import { createReadStream, existsSync, statSync } from "node:fs";
import { createServer } from "node:http";
import { extname, join, normalize } from "node:path";
import { fileURLToPath } from "node:url";
import { createGzip } from "node:zlib";
import { chromium } from "playwright";

const DIST = fileURLToPath(new URL("./dist/", import.meta.url));
const TYPES = {
  ".html": "text/html",
  ".js": "text/javascript",
  ".wasm": "application/wasm",
  ".json": "application/json",
};

export function serve({ port, isolated = true, gzip = false, extra = {} }) {
  let bytes = 0;
  const files = [];
  const server = createServer((req, res) => {
    const file = {
      name: new URL(req.url, "http://x").pathname,
      bytes: 0,
      at: Date.now(),
    };
    files.push(file);
    const write = res.write.bind(res);
    res.write = (part, ...rest) => {
      bytes += part.length;
      file.bytes += part.length;
      return write(part, ...rest);
    };
    const name = normalize(new URL(req.url, "http://x").pathname);
    if (isolated) {
      res.setHeader("Cross-Origin-Opener-Policy", "same-origin");
      res.setHeader("Cross-Origin-Embedder-Policy", "require-corp");
    }
    const path = extra[name] ?? join(DIST, name === "/" ? "index.html" : name);
    if (!existsSync(path) || !statSync(path).isFile())
      return res.writeHead(404).end();
    res.setHeader(
      "Content-Type",
      TYPES[extname(path)] ?? "application/octet-stream",
    );
    if (!gzip) return createReadStream(path).pipe(res);
    res.setHeader("Content-Encoding", "gzip");
    return createReadStream(path).pipe(createGzip()).pipe(res);
  });
  return new Promise((ok) =>
    server.listen(port, "127.0.0.1", () =>
      ok({
        url: `http://127.0.0.1:${port}/`,
        served: () => bytes,
        files: () => files,
        stop: () => server.close(),
      }),
    ),
  );
}

export const browser = () =>
  chromium.launch({ args: ["--js-flags=--max-old-space-size=2048"] });

export async function open(context, url, trial = {}) {
  const page = await context.newPage();
  page.on("pageerror", (err) =>
    console.log("  page error:", err.message.slice(0, 200)),
  );
  await page.addInitScript((given) => {
    window.__trial = given;
  }, trial);
  await page.goto(url);
  await page.waitForFunction(
    () =>
      window.ready ||
      document.getElementById("result")?.textContent.endsWith("failed"),
    null,
    { timeout: 90_000 },
  );
  return page;
}

export const text = (page, id) => page.locator(`#${id}`).textContent();
export const seen = async (page) => ({
  error: await text(page, "error"),
  result: await text(page, "result"),
  pending: await text(page, "pending"),
});

let wrong = 0;
export function claim(what, holds, got) {
  if (!holds) wrong += 1;
  console.log(
    `${holds ? "HOLDS" : "WRONG"}  ${what}${got === undefined ? "" : `  | got: ${typeof got === "string" ? got : JSON.stringify(got, (_, v) => (typeof v === "bigint" ? `${v}n` : v))}`}`,
  );
}
export const finish = () => {
  console.log(`${wrong} claims do not hold`);
  process.exitCode = wrong === 0 ? 0 : 1;
};
