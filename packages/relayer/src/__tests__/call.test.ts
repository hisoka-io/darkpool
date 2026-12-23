import type { PoolStatement } from "@hisoka/wallet-runtime";
import { getAddress, keccak256 } from "ethers";
import { afterEach, describe, expect, it } from "vitest";
import { readCall } from "../call.js";
import {
  ALICE,
  BOB,
  CHECKPOINT,
  POOL,
  poolData,
  removeTempDirs,
  setUp,
  withdraw,
  word,
} from "./fakeChain.js";

afterEach(removeTempDirs);

const read = (body: unknown) => readCall(body, POOL, ALICE);
const refusal = (error: string) => expect.objectContaining({ error });

describe("the calls it reads", () => {
  it.each<[PoolStatement, number[]]>([
    ["withdraw", [7]],
    ["transfer", [7]],
    ["join", [7, 8]],
    ["split", [7]],
  ])(
    "takes a %s and names what it spends",
    (statement: PoolStatement, nullifiers: number[]) => {
      const data = poolData(statement, { nullifiers });
      expect(read({ to: POOL.toLowerCase(), data })).toEqual({
        to: POOL,
        data,
        hash: keccak256(data),
        nullifiers: nullifiers.map(word),
        expiry: 0n,
        payee:
          statement === "withdraw"
            ? getAddress(`0x${word(1_006).slice(-40)}`)
            : null,
      });
    },
  );

  it("takes a checkpoint, which spends nothing", () => {
    expect(read(CHECKPOINT)).toEqual({
      ...CHECKPOINT,
      hash: keccak256(CHECKPOINT.data),
      nullifiers: [],
      expiry: 0n,
      payee: null,
    });
  });

  it("reads the same call in upper case as the same call", () => {
    const { to, data } = withdraw(7);
    const upper = `0x${data.slice(2).toUpperCase()}`;
    expect(read({ to, data: upper })).toEqual(read({ to, data }));
  });

  it("takes a proof bound to this relayer", () => {
    const call = withdraw(7, { context: { submitter: ALICE } });
    expect(read(call).nullifiers).toEqual([word(7)]);
  });
});

describe("the calls it turns down, with no request to the chain", () => {
  const { data } = withdraw(7);
  it.each<[string, string, unknown]>([
    ["a deposit", "wrong-call", { to: POOL, data: poolData("deposit") }],
    ["another selector", "wrong-call", { to: POOL, data: "0xa9059cbb" }],
    ["part of a selector", "wrong-call", { to: POOL, data: "0xa9" }],
    ["another pool", "wrong-pool", { to: BOB, data }],
    ["no pool", "wrong-pool", { data }],
    ["no body", "wrong-pool", null],
    ["no data", "bad-call", { to: POOL }],
    ["empty data", "bad-call", { to: POOL, data: "0x" }],
    ["data that is not hex", "bad-call", { to: POOL, data: "0xzz" }],
    ["half a byte", "bad-call", { to: POOL, data: `${data}0` }],
    [
      "junk after a selector",
      "bad-call",
      { to: POOL, data: `${data.slice(0, 10)}${"ff".repeat(64)}` },
    ],
    ["cut data", "bad-call", { to: POOL, data: data.slice(0, -64) }],
    ["trailing bytes", "bad-call", { to: POOL, data: `${data}00` }],
    [
      "bytes after a checkpoint",
      "wrong-call",
      { to: POOL, data: `${CHECKPOINT.data}00` },
    ],
    ["a short statement", "bad-call", withdraw(7, { length: 17 })],
    ["a long statement", "bad-call", withdraw(7, { length: 19 })],
    [
      "a proof bound to another sender",
      "other-sender",
      withdraw(7, { context: { submitter: BOB } }),
    ],
  ])("%s", async (_: string, error: string, body: unknown) => {
    const { chain, relayer } = setUp();
    await expect(relayer.submit(body)).rejects.toEqual(refusal(error));
    expect(chain.asked).toEqual([]);
    expect(chain.taken).toEqual([]);
  });
});
