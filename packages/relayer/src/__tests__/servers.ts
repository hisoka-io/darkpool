import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";

const open: Server[] = [];

export async function listen(server: Server): Promise<string> {
  open.push(server);
  await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}/`;
}

export async function closeServers(): Promise<void> {
  for (const server of open.splice(0)) {
    server.closeAllConnections();
    await new Promise((done) => server.close(done));
  }
}

export type Reply =
  | { result?: unknown; error?: unknown }
  | "hang"
  | "cut"
  | "busy";

/** A JSON-RPC server on a free local port. `hang` never answers, `cut` drops the line, `busy` is a page, not JSON. */
export async function rpcServer(
  reply: (method: string, params: any[]) => Reply,
): Promise<{ url: string; asked: string[] }> {
  const asked: string[] = [];
  const server = createServer(async (request, response) => {
    let text = "";
    for await (const chunk of request) text += chunk;
    const { id, method, params } = JSON.parse(text);
    asked.push(method);
    const answer = reply(method, params);
    if (answer === "hang") return;
    if (answer === "cut") return void request.socket.destroy();
    if (answer === "busy")
      return void response.writeHead(429).end("<html>busy</html>");
    response.end(JSON.stringify({ jsonrpc: "2.0", id, ...answer }));
  });
  return { url: await listen(server), asked };
}
