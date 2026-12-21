import { DirectSubmitter, DARK_POOL_INTERFACE } from "@hisoka/wallet-runtime";
import { keccak256 } from "ethers";
import { afterEach, describe, expect, it, vi } from "vitest";
import { RpcNodeError } from "../errors.js";
import {
  createTransport,
  type MixWorker,
  type Transport,
  type TransportOptions,
} from "../transport.js";

const RPC_A = "https://a.example/";
const RPC_B = "https://b.example/";
const RELAYER = "https://relayer.example";
const POOL = "0x17621323035148285F78638da2E28312f92D6250";
const TX = `0x${"ab".repeat(32)}`;
const CALL = { to: POOL, data: "0xc2c4c5c1" };
const CONTEXT = { planId: "p", nullifiers: [], commitments: [] };

interface Seen {
  readonly url: string;
  readonly method: string;
  readonly body: any;
  readonly lane?: string;
}
type Answer = { status?: number; json?: unknown } | Error;

const json = ({
  status = 200,
  json: body,
}: {
  status?: number;
  json?: unknown;
}) =>
  new Response(body === undefined ? "busy" : JSON.stringify(body), { status });

/** A server that answers like a Sepolia node and a relayer, unless `answer` says otherwise for a request. */
function open(
  options: Partial<TransportOptions> = {},
  answer: (seen: Seen, nth: number) => Answer | undefined = () => undefined,
  ready: Promise<void> = Promise.resolve(),
) {
  const mixed: Seen[] = [];
  const paged: Seen[] = [];
  const road =
    (log: Seen[]) =>
    async (
      input: string | URL | Request,
      init: RequestInit & { anonOptions?: { isolationKey: string } } = {},
    ): Promise<Response> => {
      const seen: Seen = {
        url: String(input),
        method: init.method ?? "GET",
        body:
          init.body === undefined ? undefined : JSON.parse(String(init.body)),
        ...(init.anonOptions === undefined
          ? {}
          : { lane: init.anonOptions.isolationKey }),
      };
      const nth = log.filter(
        (s) => s.url === seen.url && s.body?.method === seen.body?.method,
      ).length;
      log.push(seen);
      const given = answer(seen, nth);
      if (given instanceof Error) throw given;
      if (given !== undefined) return json(given);
      const one = (p: any) => ({
        jsonrpc: "2.0",
        id: p.id,
        result: p.method === "eth_chainId" ? "0xaa36a7" : "0x10",
      });
      if (seen.url.startsWith(RELAYER))
        return json({
          json: {
            txHash: TX,
            state: "included",
            blockNumber: 7,
            txHashes: [TX],
            paused: null,
          },
        });
      return json({
        json: Array.isArray(seen.body)
          ? seen.body.map(one)
          : one(seen.body ?? { id: 0 }),
      });
    };
  let now = 0;
  const worker: MixWorker = { ready, fetch: road(mixed), close: vi.fn() };
  const startWorker = vi.fn(() => worker);
  const transport = createTransport(
    { mode: "nox", relayerUrl: RELAYER, rpcUrls: [RPC_A, RPC_B], ...options },
    {
      startWorker,
      pageFetch: road(paged),
      clock: { now: () => now, sleep: async (ms) => void (now += ms) },
    },
  );
  opened.push(transport);
  return { transport, mixed, paged, worker, startWorker };
}
const opened: Transport[] = [];
afterEach(() => {
  for (const t of opened.splice(0)) t.close();
  vi.useRealTimers();
});

const useEverything = (t: Transport) =>
  Promise.allSettled([
    t.providers[0]!.send("eth_blockNumber", []),
    t.providers[1]!.send("eth_blockNumber", []),
    t.rpc("eth_gasPrice", []),
    t.relayer!.info(),
    t.relayer!.drip(POOL),
    t.relayer!.submit(CALL, CONTEXT),
    t.fetch("https://lookup.example/q"),
  ]);

describe("the switch", () => {
  it("on: every request leaves through the mixnet and none through the page", async () => {
    const { transport, mixed, paged } = open();
    const all = await useEverything(transport);
    expect(all.map((r) => r.status)).toEqual(all.map(() => "fulfilled"));
    expect(new Set(mixed.map((s) => new URL(s.url).host)).size).toBe(4);
    expect(paged).toEqual([]);
  });

  it("on: when the mixnet fails, the request fails; nothing goes direct", async () => {
    const { transport, mixed, paged } = open({}, () => new Error("entry gone"));
    const all = await useEverything(transport);
    expect(
      all
        .filter((r) => r.status === "fulfilled")
        .map((r) => (r as any).value.status),
    ).toEqual(["unknown"]);
    expect(mixed.length).toBeGreaterThan(7);
    expect(paged).toEqual([]);
  });

  it("off: the same requests leave from the page and no worker starts", async () => {
    const { transport, mixed, paged, startWorker } = open({ mode: "direct" });
    await useEverything(transport);
    expect(startWorker).not.toHaveBeenCalled();
    expect(mixed).toEqual([]);
    expect(new Set(paged.map((s) => new URL(s.url).host)).size).toBe(4);
    expect(transport.status.network).toBe("direct");
  });

  it("closed: nothing leaves any more", async () => {
    const { transport, mixed, worker } = open();
    transport.close();
    await expect(transport.fetch(RPC_A)).rejects.toMatchObject({
      code: "closed",
    });
    await expect(transport.rpc("eth_chainId", [])).rejects.toMatchObject({
      code: "closed",
    });
    expect(mixed).toEqual([]);
    expect(worker.close).toHaveBeenCalled();
    expect(transport.status.network).toBe("closed");
  });
});

describe("connections", () => {
  it("reads, lookups, spends and test money never share an isolation key", async () => {
    const { transport, mixed } = open();
    await useEverything(transport);
    const lanes = (part: string) => [
      ...new Set(mixed.filter((s) => s.url.includes(part)).map((s) => s.lane)),
    ];
    expect(lanes("a.example")).toEqual(["reads"]);
    expect(lanes("b.example")).toEqual(["reads"]);
    expect(lanes("lookup.example")).toEqual(["lookups"]);
    expect(lanes("/v1/submit")).toEqual(["spends"]);
    expect(lanes("/v1/status")).toEqual(["spends"]);
    expect(lanes("/v1/drip")).toEqual(["money"]);
  });

  it("each provider speaks to its own URL only, failing or not", async () => {
    const { transport, mixed } = open({}, (s) =>
      s.url === RPC_A ? { status: 429 } : undefined,
    );
    await expect(
      transport.providers[0]!.send("eth_blockNumber", []),
    ).rejects.toThrow();
    expect(new Set(mixed.map((s) => s.url))).toEqual(new Set([RPC_A]));
    expect(transport.status.rpc).toEqual(["refusing", "unknown"]);
    await expect(
      transport.providers[1]!.send("eth_blockNumber", []),
    ).resolves.toBe("0x10");
    expect(transport.status.rpc).toEqual(["refusing", "ok"]);
  });

  it("refuses a server of another chain", async () => {
    const { transport } = open({}, (s) =>
      s.body?.method === "eth_chainId"
        ? { json: { id: 0, result: "0x1" } }
        : undefined,
    );
    await expect(transport.rpc("eth_blockNumber", [])).rejects.toMatchObject({
      code: "wrong-chain",
    });
    await expect(
      transport.providers[0]!.send("eth_blockNumber", []),
    ).rejects.toMatchObject({ code: "wrong-chain" });
  });
});

describe("errors", () => {
  const data = DARK_POOL_INTERFACE.encodeErrorResult(
    "NullifierAlreadySpent",
    [],
  );
  const reverted = (s: Seen) => {
    const error = { code: 3, message: "execution reverted", data };
    if (Array.isArray(s.body))
      return {
        json: s.body.map((p: any) =>
          p.method === "eth_call"
            ? { id: p.id, error }
            : { id: p.id, result: "0x1" },
        ),
      };
    return s.body?.method === "eth_call"
      ? { json: { id: s.body.id, error } }
      : undefined;
  };

  it("a node's error keeps its code and data and is not asked again", async () => {
    const { transport, mixed } = open({}, reverted);
    const failure = await transport
      .rpc("eth_call", [CALL, "latest"])
      .catch((e: unknown) => e);
    expect(failure).toBeInstanceOf(RpcNodeError);
    expect(failure).toMatchObject({ code: 3, data });
    expect(mixed.filter((s) => s.body.method === "eth_call")).toHaveLength(1);
  });

  it("the wallet's own submitter still names the pool's error, by the raw door and by the provider", async () => {
    const { transport } = open({}, reverted);
    for (const rpc of [
      transport.rpc,
      (method: string, params: readonly unknown[]) =>
        transport.providers[0]!.send(method, [...params]),
    ]) {
      const outcome = await new DirectSubmitter({
        rpc,
        from: POOL,
        sendTransaction: () => Promise.reject(new Error("must not send")),
        sender: "wallet",
        pollIntervalMs: 1,
        receiptTimeoutMs: 1,
      }).submit(CALL, CONTEXT);
      expect(outcome).toMatchObject({
        status: "not-sent",
        errorName: "NullifierAlreadySpent",
      });
    }
  });

  it("a server's own refusal shows in the status; a revert does not", async () => {
    for (const [error, shown] of [
      [{ code: -32000, message: "Unauthorized" }, true],
      [{ code: 3, message: "x", data: "0x" }, false],
      [{ code: -32000, message: "execution reverted" }, false],
    ] as const) {
      const { transport } = open({}, (s) =>
        s.body?.method === "eth_call"
          ? { json: { id: s.body.id, error } }
          : undefined,
      );
      const states: string[] = [];
      transport.subscribe((s) => states.push(s.rpc[0]!));
      await expect(transport.rpc("eth_call", [])).rejects.toMatchObject({
        code: error.code,
      });
      expect(states.includes("refusing")).toBe(shown);
    }
  });

  it("a batch refused with one error object rejects each of its calls with that error", async () => {
    const { transport } = open({}, (s) =>
      Array.isArray(s.body)
        ? { json: { id: null, error: { code: -32005, message: "limit" } } }
        : undefined,
    );
    const both = await Promise.allSettled([
      transport.providers[0]!.send("eth_blockNumber", []),
      transport.providers[0]!.send("eth_gasPrice", []),
    ]);
    for (const r of both)
      expect(r).toMatchObject({
        status: "rejected",
        reason: { error: { code: -32005 } },
      });
  });
});

describe("tries", () => {
  const count = (seen: Seen[], method: string) =>
    seen.filter((s) => s.body?.method === method).length;

  it("a read is tried twice", async () => {
    const lostOnce = open({}, (s, nth) =>
      s.body?.method === "eth_blockNumber" && nth === 0
        ? new Error("lost")
        : undefined,
    );
    await expect(lostOnce.transport.rpc("eth_blockNumber", [])).resolves.toBe(
      "0x10",
    );
    expect(count(lostOnce.mixed, "eth_blockNumber")).toBe(2);
    const lost = open({}, (s) =>
      s.body?.method === "eth_blockNumber" ? new Error("lost") : undefined,
    );
    await expect(
      lost.transport.rpc("eth_blockNumber", []),
    ).rejects.toMatchObject({ code: "unreachable" });
    expect(count(lost.mixed, "eth_blockNumber")).toBe(2);
  });

  it("a server that says not now under HTTP 200 is asked once more", async () => {
    const spent = open({}, (s, nth) =>
      s.body?.method === "eth_getLogs" && nth === 0
        ? { json: { id: s.body.id, error: { code: 4444, message: "pruned" } } }
        : undefined,
    );
    await expect(spent.transport.rpc("eth_getLogs", [{}])).resolves.toBe(
      "0x10",
    );
    const always = open({}, (s) =>
      s.body?.method === "eth_getLogs"
        ? { json: { id: s.body.id, error: { code: -32005, message: "limit" } } }
        : undefined,
    );
    await expect(
      always.transport.rpc("eth_getLogs", [{}]),
    ).rejects.toMatchObject({ code: -32005 });
    expect(count(always.mixed, "eth_getLogs")).toBe(2);
    expect(always.transport.status.rpc[0]).toBe("refusing");
  });

  it("a signed transaction leaves once", async () => {
    const { transport, mixed } = open({}, (s) =>
      s.body?.method === "eth_sendRawTransaction"
        ? new Error("lost")
        : undefined,
    );
    await expect(
      transport.rpc("eth_sendRawTransaction", ["0x"]),
    ).rejects.toMatchObject({ code: "unreachable" });
    expect(count(mixed, "eth_sendRawTransaction")).toBe(1);
  });

  it("a spend leaves once; a lost answer is looked up by the hash of its call data", async () => {
    const { transport, mixed } = open({}, (s) =>
      s.url.endsWith("/v1/submit") ? new Error("lost") : undefined,
    );
    const spends: string[] = [];
    transport.subscribe((s) => spends.push(s.spend));
    await expect(transport.relayer!.submit(CALL, CONTEXT)).resolves.toEqual({
      status: "included",
      txHash: TX,
      blockNumber: 7,
    });
    expect(mixed.filter((s) => s.url.endsWith("/v1/submit"))).toHaveLength(1);
    expect(mixed.at(-1)!.url).toBe(
      `${RELAYER}/v1/status/${keccak256(CALL.data)}`,
    );
    expect(spends).toContain("checking");
    expect(transport.status.spend).toBe("idle");
  });

  it("a spend nobody can account for ends unknown, with the hash to ask about later", async () => {
    const { transport, mixed } = open({}, (s) =>
      s.url.startsWith(RELAYER) ? new Error("gone") : undefined,
    );
    await expect(
      transport.relayer!.submit(CALL, CONTEXT),
    ).resolves.toMatchObject({
      status: "unknown",
      resumeToken: keccak256(CALL.data),
    });
    expect(
      mixed.filter((s) => s.method === "POST" && s.url.startsWith(RELAYER)),
    ).toHaveLength(1);
    expect(transport.status.relayer).toBe("unreachable");
  });

  it("a refusal is final: the pool's error name comes through, the relayer's own word does not pose as one", async () => {
    for (const [error, name] of [
      ["NullifierAlreadySpent", "NullifierAlreadySpent"],
      ["paused", undefined],
    ] as const) {
      const { transport, mixed } = open({}, (s) =>
        s.url.endsWith("/v1/submit")
          ? { status: 422, json: { error, detail: "d" } }
          : undefined,
      );
      const outcome = await transport.relayer!.submit(CALL, CONTEXT);
      expect(outcome).toMatchObject({ status: "not-sent", stage: "relayer" });
      expect((outcome as { errorName?: string }).errorName).toBe(name);
      expect(mixed.filter((s) => s.url.startsWith(RELAYER))).toHaveLength(1);
      expect(transport.status.relayer).toBe(
        error === "paused" ? "paused" : "ok",
      );
    }
  });
});

describe("status", () => {
  it("says no-entry after 20 s, and ready when an entry answers later", async () => {
    vi.useFakeTimers();
    let answer = () => {};
    const { transport } = open(
      {},
      undefined,
      new Promise<void>((ok) => (answer = ok)),
    );
    expect(transport.status.network).toBe("connecting");
    await vi.advanceTimersByTimeAsync(19_900);
    expect(transport.status.network).toBe("connecting");
    await vi.advanceTimersByTimeAsync(200);
    expect(transport.status.network).toBe("no-entry");
    answer();
    await vi.advanceTimersByTimeAsync(0);
    expect(transport.status.network).toBe("ready");
  });

  it("says a server is slow while a request to it still waits", async () => {
    vi.useFakeTimers();
    let release = () => {};
    const held = new Promise<void>((ok) => (release = ok));
    const transport = createTransport(
      { mode: "nox", relayerUrl: null, rpcUrls: [RPC_A] },
      {
        startWorker: () => ({
          ready: Promise.resolve(),
          fetch: async () => {
            await held;
            return json({ json: { id: 1, result: "0xaa36a7" } });
          },
          close: () => undefined,
        }),
        pageFetch: () => Promise.reject(new Error("page")),
        clock: { now: () => 0, sleep: async () => undefined },
      },
    );
    opened.push(transport);
    const read = transport.rpc("eth_chainId", []);
    await vi.advanceTimersByTimeAsync(12_100);
    expect(transport.status.rpc).toEqual(["slow"]);
    release();
    await read;
    expect(transport.status.rpc).toEqual(["ok"]);
    expect(transport.relayer).toBeNull();
    expect(transport.status.relayer).toBe("none");
  });
});
