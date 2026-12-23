import { Contract } from "ethers";
import { afterEach, describe, expect, it, vi } from "vitest";
import { TransportError } from "../errors.js";
import { borrowTransport, lendTransport } from "../loan.js";
import { createTransport, type Transport } from "../transport.js";

const RPC_A = "https://a.example/";
const RPC_B = "https://b.example/";
const POOL = "0x17621323035148285F78638da2E28312f92D6250";
const TX = `0x${"ab".repeat(32)}`;
const CALL = { to: POOL, data: "0xc2c4c5c1" };

interface Asked {
  readonly url: string;
  readonly body: any;
  readonly signal: AbortSignal | null | undefined;
}

/** A page's transport whose requests end here. */
function page(
  answer: (asked: Asked) => unknown = () => undefined,
  relayerUrl: string | null = "https://r.example",
): { transport: Transport; asked: Asked[] } {
  const asked: Asked[] = [];
  const transport = createTransport(
    { mode: "direct", relayerUrl, rpcUrls: [RPC_A, RPC_B] },
    {
      startWorker: () => Promise.reject(new Error("off")) as never,
      pageFetch: async (input, init = {}) => {
        const body =
          typeof init.body === "string" ? JSON.parse(init.body) : init.body;
        const seen = { url: String(input), body, signal: init.signal };
        asked.push(seen);
        const given = await answer(seen);
        if (given instanceof Error) throw given;
        if (given instanceof Response) return given;
        const one = (p: any) => ({
          jsonrpc: "2.0",
          id: p.id,
          result: p.method === "eth_chainId" ? "0xaa36a7" : "0x10",
        });
        return Response.json(
          given ??
            (Array.isArray(body)
              ? body.map(one)
              : seen.url.endsWith("/v1/submit")
                ? { txHash: TX }
                : seen.url.includes("/v1/")
                  ? { state: "included", txHash: TX, blockNumber: 7 }
                  : one(body)),
        );
      },
      clock: { now: () => 0, sleep: async () => {} },
    },
  );
  return { transport, asked };
}

const channels: MessageChannel[] = [];
afterEach(() => {
  for (const { port1, port2 } of channels.splice(0)) {
    port1.close();
    port2.close();
  }
});

/** The two threads' ends of a real channel, so every message is copied as a browser would. */
async function lend(current: () => Transport) {
  const channel = new MessageChannel();
  channels.push(channel);
  const [worker, scope] = [channel.port1, channel.port2];
  worker.start();
  scope.start();
  lendTransport(worker, current);
  return { worker, scope, loan: await borrowTransport(scope) };
}

describe("a transport lent to the wallet's worker", () => {
  it("reads through the page's servers, first and spare", async () => {
    const { transport, asked } = page();
    const { loan } = await lend(() => transport);
    const [first, spare] = loan.nodes;
    expect(await first.send("eth_blockNumber", [])).toBe("0x10");
    expect(await spare!.send("eth_gasPrice", [])).toBe("0x10");
    const urls = (method: string) =>
      asked
        .filter((a) => [a.body].flat().some((p: any) => p.method === method))
        .map((a) => a.url);
    expect(urls("eth_blockNumber")).toEqual([RPC_A]);
    expect(urls("eth_gasPrice")).toEqual([RPC_B]);
    expect((await first.getNetwork()).chainId).toBe(11_155_111n);
  });

  it("keeps a node's revert data and the transport's own error code", async () => {
    const abi = ["error NullifierAlreadySpent()", "function spend() view"];
    const { transport } = page(({ body, url }) => {
      if (url === RPC_B) return new Error("cut");
      const revert = {
        code: 3,
        message: "execution reverted",
        data: new Contract(POOL, abi).interface.encodeErrorResult(
          "NullifierAlreadySpent",
          [],
        ),
      };
      const one = (p: any) =>
        p.method === "eth_call"
          ? { id: p.id, error: revert }
          : { id: p.id, result: "0xaa36a7" };
      return Array.isArray(body) ? body.map(one) : one(body);
    });
    const { loan } = await lend(() => transport);
    const [first, spare] = loan.nodes;
    await expect(
      new Contract(POOL, abi, first).getFunction("spend")(),
    ).rejects.toMatchObject({ revert: { name: "NullifierAlreadySpent" } });
    const failure = await spare!.send("eth_gasPrice", []).catch((e) => e);
    expect(failure).toBeInstanceOf(TransportError);
    expect(failure.code).toBe("unreachable");
  });

  it("hands a spend to the page's relayer once, without the wallet's context", async () => {
    const { transport, asked } = page();
    const { loan } = await lend(() => transport);
    const context = {
      planId: "p",
      nullifiers: [() => 1 as never],
      commitments: [],
    };
    await expect(
      loan.submitter!.submit(CALL, context as never),
    ).resolves.toEqual({ status: "included", txHash: TX, blockNumber: 7 });
    expect(loan.submitter!.sender).toBe("relayer");
    expect(asked.filter((a) => a.url.endsWith("/v1/submit"))).toMatchObject([
      { body: CALL },
    ]);
  });

  it("lends no relayer when the page has none", async () => {
    const { transport } = page(undefined, null);
    const { loan } = await lend(() => transport);
    expect(loan.submitter).toBeUndefined();
  });

  it("follows the page to its next transport; a spend that finds no relayer there is not sent", async () => {
    const one = page();
    const two = page(undefined, null);
    let now = one.transport;
    const { loan } = await lend(() => now);
    await loan.nodes[0].send("eth_blockNumber", []);
    one.transport.close();
    await expect(
      loan.nodes[0].send("eth_blockNumber", []),
    ).rejects.toMatchObject({ code: "closed" });
    now = two.transport;
    expect(await loan.nodes[0].send("eth_blockNumber", [])).toBe("0x10");
    expect(two.asked.length).toBeGreaterThan(0);
    await expect(
      loan.submitter!.submit(CALL, {
        planId: "",
        nullifiers: [],
        commitments: [],
      }),
    ).resolves.toMatchObject({ status: "not-sent" });
  });

  it("carries a private lookup there and back, bytes and headers", async () => {
    const { transport, asked } = page(
      () =>
        new Response(new Uint8Array([1, 0, 255]), {
          status: 207,
          headers: { "x-kind": "sealed" },
        }),
    );
    const { loan } = await lend(() => transport);
    const answer = await loan.fetch("https://lookup.example/q", {
      method: "POST",
      headers: { "content-type": "application/octet-stream" },
      body: new Uint8Array([9, 0, 8]),
    });
    expect(answer.status).toBe(207);
    expect(answer.headers.get("x-kind")).toBe("sealed");
    expect([...new Uint8Array(await answer.arrayBuffer())]).toEqual([
      1, 0, 255,
    ]);
    expect([...new Uint8Array(asked[0]!.body)]).toEqual([9, 0, 8]);
  });

  it("carries the caller's redirect rule, and a GET without a body where Request has none to show", async () => {
    const { transport } = page();
    const seen: RequestInit[] = [];
    const watched = {
      ...transport,
      fetch: async (_: unknown, init: RequestInit) => {
        seen.push(init);
        return new Response("ok");
      },
    } as unknown as Transport;
    const { loan } = await lend(() => watched);
    const own = Object.getOwnPropertyDescriptor(Request.prototype, "body")!;
    Object.defineProperty(Request.prototype, "body", { get: () => undefined });
    try {
      await loan.fetch("https://lookup.example/q", { redirect: "error" });
      await loan.fetch("https://lookup.example/q", {
        method: "POST",
        body: "x",
      });
    } finally {
      Object.defineProperty(Request.prototype, "body", own);
    }
    expect(seen).toMatchObject([
      { method: "GET", body: null, redirect: "error" },
      { method: "POST", redirect: "follow" },
    ]);
    expect((seen[1]!.body as ArrayBuffer).byteLength).toBe(1);
  });

  it("a lookup the worker gives up ends on the page too", async () => {
    const { transport, asked } = page(() => new Promise(() => {}));
    const { loan } = await lend(() => transport);
    const stop = new AbortController();
    const lookup = loan.fetch("https://lookup.example/q", {
      signal: stop.signal,
    });
    await vi.waitFor(() => expect(asked).toHaveLength(1));
    stop.abort(new Error("enough"));
    await expect(lookup).rejects.toThrow("enough");
    await vi.waitFor(() => expect(asked[0]!.signal!.aborted).toBe(true));
  });

  it("leaves other messages on the channel alone", async () => {
    const { transport } = page();
    const { worker, scope, loan } = await lend(() => transport);
    const heard: unknown[] = [];
    scope.addEventListener("message", ({ data }) => heard.push(data));
    worker.postMessage({ to: "howl-wallet", reply: 1, value: "wrong" });
    worker.postMessage(null);
    scope.postMessage({ to: "howl-wallet", ask: 0, name: "open" });
    expect(await loan.nodes[0].send("eth_blockNumber", [])).toBe("0x10");
    expect(heard).toContainEqual({
      to: "howl-wallet",
      reply: 1,
      value: "wrong",
    });
  });
});
