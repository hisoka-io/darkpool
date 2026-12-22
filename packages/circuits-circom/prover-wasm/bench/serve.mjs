// Static files on 127.0.0.1; with `isolated` the page may share memory between threads.
import { createReadStream, existsSync } from "node:fs";
import { createServer } from "node:http";
import { extname, join, normalize } from "node:path";

const TYPES = {
  ".html": "text/html",
  ".js": "text/javascript",
  ".wasm": "application/wasm",
  ".json": "application/json",
};

export async function serve({ port, roots, isolated }) {
  if (!(port >= 19280 && port <= 19299))
    throw new Error(`port ${port} is outside 19280 to 19299`);
  const server = createServer((request, response) => {
    const path = normalize(
      new URL(request.url, "http://127.0.0.1").pathname,
    ).replace(/^\/$/, "/index.html");
    const file = roots
      .map((root) => join(root, path))
      .find((f) => existsSync(f));
    if (path.includes("..") || file === undefined) {
      response.writeHead(404).end();
      return;
    }
    const headers = {
      "content-type": TYPES[extname(file)] ?? "application/octet-stream",
      "cache-control": "no-store",
    };
    if (isolated) {
      headers["cross-origin-opener-policy"] = "same-origin";
      headers["cross-origin-embedder-policy"] = "require-corp";
    }
    response.writeHead(200, headers);
    createReadStream(file).pipe(response);
  });
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, "127.0.0.1", resolve);
  });
  return server;
}
