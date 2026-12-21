import { afterEach, describe, expect, it, vi } from "vitest";
import { TransportError } from "../errors.js";
import { type MixInit, MixRoad, type MixWorker } from "../mixnet.js";
import type { NetworkState } from "../status.js";
import { createTransport } from "../transport.js";

const URL_A = "https://a.example/";
const LANE: MixInit = { anonOptions: { isolationKey: "reads" } };
const gone = () =>
  Object.assign(new Error("NoTunnelExitError: No exit offers TLS tunnels"), {
    code: "network-error",
  });
const silent = () =>
  new Error(
    "TunnelOpenTimeoutError: The tunnel exit did not answer the open within 5000 ms",
  );

interface Fake extends MixWorker {
  readonly crash: () => void;
  readonly asked: string[];
  readonly start: () => void;
  /** Its file could not be loaded. */
  readonly stay: () => void;
  readonly closed: () => number;
}

/** Workers that answer as `answers` says, one list entry a worker; the last entry serves every later worker. */
function setUp(
  answers: ((url: string) => Promise<Response> | Error)[],
  startAtOnce = true,
) {
  const workers: Fake[] = [];
  const states: NetworkState[] = [];
  const start = () => {
    const answer = answers[Math.min(workers.length, answers.length - 1)]!;
    let ready = () => {};
    let refuse = (_: Error) => {};
    let crash = () => {};
    const log = new Promise<never>(
      (_, no) => (crash = () => no(new Error("the worker ended"))),
    );
    const asked: string[] = [];
    const close = vi.fn();
    const worker: Fake = {
      ready: new Promise((ok, no) => {
        ready = ok;
        refuse = no;
      }),
      fetch: async (input) => {
        asked.push(
          input instanceof Request ? await input.text() : String(input),
        );
        const given = answer(String(input));
        if (given instanceof Error) throw given;
        return given;
      },
      acceptLog: () => log,
      close,
      asked,
      crash: () => crash(),
      start: () => ready(),
      stay: () => refuse(new Error("no resolver yielded bytes")),
      closed: () => close.mock.calls.length,
    };
    if (startAtOnce) ready();
    workers.push(worker);
    return worker;
  };
  const road = new MixRoad(start, "/worker.js", {}, (s) => states.push(s));
  roads.push(road);
  return { road, workers, states };
}
const roads: MixRoad[] = [];
afterEach(() => {
  for (const road of roads.splice(0)) road.close();
  vi.useRealTimers();
});
const fine = async () => new Response("ok");

describe("when the worker has no exit left", () => {
  it.each([
    ["every exit is skipped", gone],
    ["the last exit gave no answer", silent],
  ])(
    "a fresh worker serves the request: %s",
    async (_: string, failure: () => Error) => {
      const { road, workers, states } = setUp([failure, fine]);
      await road.ready;
      const answer = await road.fetch(URL_A, LANE);
      expect(await answer.text()).toBe("ok");
      expect(workers.map((w) => w.asked.length)).toEqual([1, 1]);
      expect(workers.map((w) => w.closed())).toEqual([1, 0]);
      expect(states).toEqual(["ready", "connecting", "ready"]);
    },
  );

  it("the request's body goes along, also inside a Request", async () => {
    const { road, workers } = setUp([gone, fine]);
    await road.fetch(
      new Request(URL_A, { method: "POST", body: "call" }),
      LANE,
    );
    expect(workers.map((w) => w.asked)).toEqual([["call"], ["call"]]);
  });

  it("it is tried once more, then told as never sent", async () => {
    const { road, workers, states } = setUp([gone]);
    await road.ready;
    await expect(road.fetch(URL_A, LANE)).rejects.toMatchObject({
      code: "unsent",
    });
    expect(workers).toHaveLength(2);
    expect(states).toEqual(["ready", "connecting", "no-exit"]);
  });

  it("while no exit answers, fresh workers come ever further apart and the page is told", async () => {
    vi.useFakeTimers();
    const { road, workers, states } = setUp([gone]);
    await road.ready;
    const at: number[] = [];
    const start = Date.now();
    for (let s = 0; s < 600; s += 3) {
      const before = workers.length;
      await road.fetch(URL_A, LANE).catch(() => undefined);
      expect(states.at(-1)).toBe("no-exit");
      if (workers.length > before) at.push((Date.now() - start) / 1_000);
      await vi.advanceTimersByTimeAsync(3_000);
    }
    expect(at.slice(0, 5)).toEqual([0, 15, 45, 105, 165]);
    expect(workers.length).toBeLessThan(15);
    expect(workers.filter((w) => w.closed() === 0)).toHaveLength(1);
  });

  it("goes on by itself once an exit answers again, and then renews at once", async () => {
    vi.useFakeTimers();
    let up = false;
    const answer = (): Promise<Response> | Error => (up ? fine() : gone());
    const { road, workers, states } = setUp([answer]);
    await road.ready;
    await road.fetch(URL_A, LANE).catch(() => undefined);
    up = true;
    await road.fetch(URL_A, LANE);
    expect(states.at(-1)).toBe("ready");
    expect(workers).toHaveLength(2);
    up = false;
    await road.fetch(URL_A, LANE).catch(() => undefined);
    expect(workers).toHaveLength(3);
  });

  it("a worker that crashed is replaced by the next request, and `failed` stays shown until then", async () => {
    vi.useFakeTimers();
    const { road, workers, states } = setUp([gone, fine, fine]);
    await road.ready;
    await road.fetch(URL_A, LANE);
    workers[1]!.crash();
    await vi.advanceTimersByTimeAsync(25_000);
    expect(states.at(-1)).toBe("failed");
    expect(await (await road.fetch(URL_A, LANE)).text()).toBe("ok");
    expect(states.at(-1)).toBe("ready");
    expect(workers.map((w) => w.closed() > 0)).toEqual([true, true, false]);
  });

  it("a fresh worker that crashes before anything got through stays shown as failed", async () => {
    vi.useFakeTimers();
    const { road, workers, states } = setUp([
      gone,
      () => new Promise<Response>(() => {}),
    ]);
    await road.ready;
    void road.fetch(URL_A, LANE).catch(() => undefined);
    await vi.advanceTimersByTimeAsync(0);
    workers[1]!.crash();
    await vi.advanceTimersByTimeAsync(30_000);
    expect(states).toEqual(["ready", "connecting", "failed"]);
  });

  it("a break that also keeps the fresh worker's file away is not the end", async () => {
    vi.useFakeTimers();
    const { road, workers, states } = setUp([gone, fine, fine], false);
    workers[0]!.start();
    const first = road.fetch(URL_A, LANE).catch((e) => e);
    await vi.advanceTimersByTimeAsync(0);
    workers[1]!.stay();
    expect(await first).toMatchObject({ code: "unsent" });
    expect(states.at(-1)).toBe("failed");
    await expect(road.fetch(URL_A, LANE)).rejects.toMatchObject({
      code: "unsent",
    });
    expect(workers).toHaveLength(2);
    await vi.advanceTimersByTimeAsync(15_000);
    const later = road.fetch(URL_A, LANE);
    await vi.advanceTimersByTimeAsync(0);
    workers[2]!.start();
    expect(await (await later).text()).toBe("ok");
    expect(states.at(-1)).toBe("ready");
  });

  it("a request that runs out of time before the fresh worker is open never left", async () => {
    const { road, workers } = setUp([gone, fine], false);
    workers[0]!.start();
    await expect(
      road.fetch(URL_A, { ...LANE, signal: AbortSignal.timeout(20) }),
    ).rejects.toMatchObject({ code: "unsent" });
    const stop = new AbortController();
    setTimeout(() => stop.abort(new Error("the caller's own words")), 5);
    await expect(
      road.fetch(URL_A, { ...LANE, signal: stop.signal }),
    ).resolves.toBeDefined();
    expect(workers[1]!.asked).toHaveLength(1);
  });

  it("a close ends a request that waits for a fresh worker", async () => {
    const { road, workers } = setUp([gone, fine], false);
    workers[0]!.start();
    const waiting = road.fetch(URL_A, LANE);
    await new Promise((ok) => setTimeout(ok, 5));
    road.close();
    await expect(waiting).rejects.toMatchObject({ code: "closed" });
    expect(workers[1]!.asked).toHaveLength(0);
  });

  it("requests that fail together share one fresh worker", async () => {
    const { road, workers } = setUp([gone, fine]);
    await Promise.all([1, 2, 3, 4].map(() => road.fetch(URL_A, LANE)));
    expect(workers).toHaveLength(2);
    expect(workers[1]!.asked).toHaveLength(4);
  });

  it("the old worker finishes what it carries before it is closed", async () => {
    let finish = () => {};
    const slow = new Promise<Response>(
      (ok) => (finish = () => ok(new Response("late"))),
    );
    const { road, workers } = setUp([
      (url) => (url.endsWith("slow") ? slow : gone()),
      fine,
    ]);
    const carried = road.fetch(`${URL_A}slow`, LANE);
    await road.fetch(URL_A, LANE);
    expect(workers[0]!.closed()).toBe(0);
    finish();
    expect(await (await carried).text()).toBe("late");
    expect(workers[0]!.closed()).toBe(1);
  });

  it("a server that no exit can reach: never sent, and the worker stays", async () => {
    const { road, workers, states } = setUp([
      () =>
        new Error(
          "TunnelRejectedError: The tunnel exit refused seq 0: ConnectFailed",
        ),
    ]);
    await road.ready;
    await expect(road.fetch(URL_A, LANE)).rejects.toMatchObject({
      code: "unsent",
    });
    expect(workers).toHaveLength(1);
    expect(states).toEqual(["ready"]);
  });

  it.each([
    "tunnel exit refused seq 0: x",
    "TunnelRejectedError: The tunnel exit refused seq 0: x",
    "No exit offers TLS tunnels",
    "TunnelOpenTimeoutError: The tunnel exit did not answer the open within 8000 ms",
  ])(
    "an exit that writes %j into its refusal is not believed",
    async (words: string) => {
      const { road, workers } = setUp([
        () =>
          new Error(
            `TunnelRejectedError: The tunnel exit refused seq 1: ByteLimit (${words})`,
          ),
      ]);
      const failure = await road.fetch(URL_A, LANE).catch((e) => e);
      expect(failure).not.toBeInstanceOf(TransportError);
      expect(workers).toHaveLength(1);
    },
  );

  it("a refusal after the tunnel opened may have left", async () => {
    const { road } = setUp([
      () =>
        new Error(
          "TunnelRejectedError: The tunnel exit refused seq 1: UpstreamClosed",
        ),
    ]);
    await expect(road.fetch(URL_A, LANE)).rejects.toThrow(/seq 1/);
  });

  it("any other failure may have left, so it is the caller's", async () => {
    const { road, workers } = setUp([
      () =>
        new Error("TunnelTimeoutError: Tunnel exchange seq 1 did not finish"),
      fine,
    ]);
    await expect(road.fetch(URL_A, LANE)).rejects.toThrow(/seq 1/);
    expect(workers).toHaveLength(1);
  });

  it("a closed road starts no fresh worker", async () => {
    let fail = (_: Error) => {};
    const { road, workers } = setUp([
      () => new Promise<Response>((_, no) => (fail = no)),
      fine,
    ]);
    const asked = road.fetch(URL_A, LANE).catch((e: Error) => e.message);
    await Promise.resolve();
    road.close();
    fail(gone());
    await asked;
    expect(workers).toHaveLength(1);
  });

  it.each([
    [false, "no-entry"],
    [true, "no-exit"],
  ])(
    "a fresh worker that gets nowhere is reported after 20 s: with an entry %s, %s",
    async (entry: boolean, told: string) => {
      vi.useFakeTimers();
      const { road, workers, states } = setUp(
        [gone, () => new Promise<Response>(() => {})],
        false,
      );
      workers[0]!.start();
      void road.fetch(URL_A, LANE).catch(() => undefined);
      await vi.advanceTimersByTimeAsync(0);
      if (entry) workers[1]!.start();
      await vi.advanceTimersByTimeAsync(20_000);
      expect(states).toEqual(["ready", "connecting", told]);
    },
  );
});

it("a spend made while the road is opened again waits for it and leaves once", async () => {
  const call = { to: `0x${"17".repeat(20)}`, data: "0xc2c4c5c1" };
  const context = { planId: "p", nullifiers: [], commitments: [] };
  const sent: string[] = [];
  let open = () => {};
  let started = 0;
  const transport = createTransport(
    { mode: "nox", relayerUrl: "https://r.example", rpcUrls: [URL_A] },
    {
      startWorker: () => {
        const nth = started++;
        return {
          ready:
            nth === 0 ? Promise.resolve() : new Promise((ok) => (open = ok)),
          fetch: async (input) => {
            if (nth === 0) throw gone();
            sent.push(String(input));
            return Response.json({
              txHash: "0x1",
              state: "included",
              blockNumber: 7,
              result: "0xaa36a7",
            });
          },
          acceptLog: () => new Promise(() => {}),
          close: () => {},
        };
      },
      pageFetch: () => Promise.reject(new Error("the page's own fetch")),
      clock: { now: () => 0, sleep: async () => {} },
    },
  );
  await transport.ready;
  const read = transport.rpc("eth_chainId", []);
  await new Promise((ok) => setTimeout(ok, 5));
  expect(transport.status.network).toBe("connecting");
  const landed = transport.relayer!.submit(call, context);
  await new Promise((ok) => setTimeout(ok, 5));
  expect(sent).toEqual([]);
  open();
  await expect(landed).resolves.toMatchObject({ status: "included" });
  await expect(read).resolves.toBe("0xaa36a7");
  expect(sent.filter((url) => url.endsWith("/v1/submit"))).toHaveLength(1);
  transport.close();
});

it("a spend is told not-sent when no exit took it, and is not looked for", async () => {
  const asked: string[] = [];
  const transport = createTransport(
    { mode: "nox", relayerUrl: "https://r.example", rpcUrls: [URL_A] },
    {
      startWorker: () => ({
        ready: Promise.resolve(),
        fetch: async (input) => {
          asked.push(String(input));
          throw gone();
        },
        acceptLog: () => new Promise(() => {}),
        close: () => {},
      }),
      pageFetch: () => Promise.reject(new Error("the page's own fetch")),
      clock: { now: () => 0, sleep: async () => {} },
    },
  );
  await transport.ready;
  await expect(
    transport.relayer!.submit(
      { to: `0x${"17".repeat(20)}`, data: "0xc2c4c5c1" },
      { planId: "p", nullifiers: [], commitments: [] },
    ),
  ).resolves.toMatchObject({ status: "not-sent", stage: "network" });
  expect(new Set(asked)).toEqual(new Set(["https://r.example/v1/info"]));
  expect(transport.status.network).toBe("no-exit");
  transport.close();
});
