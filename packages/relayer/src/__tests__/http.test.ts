import { connect } from "node:net";
import { keccak256 } from "ethers";
import { afterEach, describe, expect, it } from "vitest";
import { serve } from "../http.js";
import {
  ALICE,
  POOL,
  removeTempDirs,
  setUp,
  withdraw,
  word,
} from "./fakeChain.js";
import { closeServers, listen } from "./servers.js";

afterEach(async () => {
  await closeServers();
  removeTempDirs();
});

async function open(settings: Parameters<typeof setUp>[0] = {}) {
  const bench = setUp(settings);
  const url = await listen(serve(bench.relayer));
  const ask = async (path: string, init?: RequestInit) => {
    const response = await fetch(new URL(path, url), init);
    return { response, status: response.status, body: await response.json() };
  };
  const post = (path: string, body: unknown) =>
    ask(path, {
      method: "POST",
      body: typeof body === "string" ? body : JSON.stringify(body),
    });
  return { ...bench, url, ask, post };
}

describe("the service", () => {
  it("tells its address, ceilings and whether it is paused", async () => {
    const { ask, relayer } = await open();
    expect(await ask("/v1/info")).toMatchObject({
      status: 200,
      body: {
        chainId: 11_155_111,
        pool: POOL,
        relayer: relayer.address,
        paused: null,
        limits: {
          maxGasPriceWei: "1000000000",
          maxWeiPerDay: "10000000000000000",
          maxSpendsPerHour: 60,
        },
        drip: { tokenAmount: "100000000", wei: "200000000000000", left: 50 },
      },
    });
  });

  it("lands a spend and tells its status by either hash", async () => {
    const { ask, chain, post } = await open();
    const call = withdraw(1);
    const { status, body } = await post("/v1/submit", call);
    expect(status).toBe(200);
    expect(body).toEqual({ txHash: chain.taken[0]!.hash });
    for (const hash of [body.txHash, keccak256(call.data)])
      expect((await ask(`/v1/status/${hash}`)).body).toEqual({
        state: "pending",
        ...body,
      });
    expect((await ask(`/v1/status/${word(9)}`)).body).toEqual({
      state: "unknown",
    });
  });

  it("gives test money and answers with both hashes", async () => {
    const { chain, post } = await open();
    expect(await post("/v1/drip", { address: ALICE })).toMatchObject({
      status: 200,
      body: { txHashes: chain.taken.map((tx) => tx.hash) },
    });
    expect(await post("/v1/drip", { address: ALICE })).toMatchObject({
      status: 409,
      body: { error: "already-given" },
    });
  });

  it("answers a refusal with the pool's error name", async () => {
    const { chain, post } = await open();
    chain.poolError = "NullifierAlreadySpent";
    expect(await post("/v1/submit", withdraw(1))).toMatchObject({
      status: 422,
      body: { error: "NullifierAlreadySpent" },
    });
  });

  it("answers 503 and no inner detail when the chain is out of reach", async () => {
    const { ask, chain, post } = await open();
    chain.down = true;
    const body = {
      error: "trouble",
      detail: "the relayer could not reach the chain",
    };
    for (const answer of [
      await ask("/v1/info"),
      await post("/v1/submit", withdraw(1)),
      await post("/v1/drip", { address: ALICE }),
    ])
      expect(answer).toMatchObject({ status: 503, body });
  });

  it.each([
    ["GET", "/"],
    ["GET", "/v1/submit"],
    ["POST", "/v1/info"],
    ["GET", "/v1/status/0x12"],
  ])("has nothing at %s %s", async (method: string, path: string) => {
    const { ask } = await open();
    expect(await ask(path, { method })).toMatchObject({
      status: 404,
      body: { error: "no-such-path" },
    });
  });
});

describe("browsers", () => {
  const ALLOWED = {
    "access-control-allow-origin": "*",
    "access-control-allow-methods": "GET, POST",
    "access-control-allow-headers": "content-type",
    "cross-origin-resource-policy": "cross-origin",
  };
  const allows = (response: Response) =>
    expect(Object.fromEntries(response.headers)).toMatchObject(ALLOWED);

  it("may read an answer and a refusal from any page", async () => {
    const { ask, post } = await open();
    allows((await ask("/v1/info")).response);
    const refused = await post("/v1/submit", {});
    expect(refused.status).toBe(422);
    allows(refused.response);
  });

  it("get their preflight answered", async () => {
    const { chain, url } = await open();
    const response = await fetch(new URL("/v1/submit", url), {
      method: "OPTIONS",
    });
    expect(response.status).toBe(204);
    allows(response);
    expect(chain.asked).toEqual([]);
  });
});

describe("a body it does not take", () => {
  it.each([64 * 1024 + 1, 8 * 1024 * 1024])(
    "of %i bytes gets 413",
    async (size: number) => {
      const { chain, post } = await open();
      expect(await post("/v1/submit", "x".repeat(size))).toMatchObject({
        status: 413,
        body: { error: "too-large" },
      });
      expect(chain.asked).toEqual([]);
    },
  );

  it("never leaves the next request on its connection without an answer", async () => {
    const { url } = await open();
    const heard = await new Promise<string>((done, fail) => {
      const line = connect(Number(new URL(url).port), "127.0.0.1");
      const late = setTimeout(() => fail(new Error("silence")), 2_000);
      let text = "";
      const end = () => {
        clearTimeout(late);
        line.destroy();
        done(text);
      };
      line.on("data", (chunk) => {
        text += String(chunk);
        if (text.includes("HTTP/1.1 200")) end();
      });
      line.on("error", end).on("close", end);
      const size = 200_000;
      line.write(
        `POST /v1/submit HTTP/1.1\r\nhost: x\r\ncontent-length: ${size}\r\n\r\n`,
      );
      line.write("x".repeat(size));
      line.write("GET /v1/info HTTP/1.1\r\nhost: x\r\n\r\n");
    });
    expect(heard).toContain("HTTP/1.1 413");
  });

  it("of 64 KiB is read, and gets 400 when it is not JSON", async () => {
    const { post } = await open();
    expect(await post("/v1/submit", "x".repeat(64 * 1024))).toMatchObject({
      status: 400,
      body: { error: "bad-json" },
    });
  });
});
