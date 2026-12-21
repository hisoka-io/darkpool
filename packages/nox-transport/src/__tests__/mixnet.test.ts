import { afterEach, describe, expect, it, vi } from "vitest";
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
  readonly asked: string[];
  readonly start: () => void;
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
    const asked: string[] = [];
    const close = vi.fn();
    const worker: Fake = {
      ready: new Promise((ok) => (ready = ok)),
      fetch: async (input) => {
        asked.push(
          input instanceof Request ? await input.text() : String(input),
        );
        const given = answer(String(input));
        if (given instanceof Error) throw given;
        return given;
      },
      acceptLog: () => new Promise(() => {}),
      close,
      asked,
      start: () => ready(),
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

  it("it is tried once more, not for ever", async () => {
    const { road, workers } = setUp([gone]);
    await expect(road.fetch(URL_A, LANE)).rejects.toThrow(/No exit/);
    expect(workers).toHaveLength(2);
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

  it("a fresh worker that finds no entry is reported after 20 s", async () => {
    vi.useFakeTimers();
    const { road, workers, states } = setUp([gone, fine], false);
    workers[0]!.start();
    await road.fetch(URL_A, LANE);
    await vi.advanceTimersByTimeAsync(20_000);
    expect(states).toEqual(["ready", "connecting", "no-entry"]);
  });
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
  await transport.rpc("eth_chainId", []);
  expect(transport.status.network).toBe("connecting");
  sent.length = 0;
  const landed = transport.relayer!.submit(call, context);
  await new Promise((ok) => setTimeout(ok, 5));
  expect(sent).toEqual([]);
  open();
  await expect(landed).resolves.toMatchObject({ status: "included" });
  expect(sent.filter((url) => url.endsWith("/v1/submit"))).toHaveLength(1);
  transport.close();
});
