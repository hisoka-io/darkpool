import { rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import type { RelayerConfig } from "../config.js";
import {
  DAY,
  type FakeChain,
  GWEI,
  HOUR,
  removeTempDirs,
  setUp,
  withdraw,
} from "./fakeChain.js";

afterEach(removeTempDirs);

type Bench = ReturnType<typeof setUp>;
const PAUSED = { error: "paused", httpStatus: 503 };

/** What one spend is booked at on a fresh chain. */
async function booking(): Promise<bigint> {
  const { relayer, store } = setUp();
  await relayer.submit(withdraw(1));
  return store.weiSince(0);
}

async function refusesThenRecovers(
  bench: Bench,
  reason: RegExp,
  recover: (chain: FakeChain) => void,
): Promise<void> {
  const { chain, relayer } = bench;
  const sent = chain.taken.length;
  await expect(relayer.submit(withdraw(50))).rejects.toMatchObject(PAUSED);
  await expect(
    relayer.drip({ address: `0x${"d1".repeat(20)}` }),
  ).rejects.toMatchObject(PAUSED);
  expect((await relayer.info()).paused).toMatch(reason);
  expect(chain.taken).toHaveLength(sent);
  recover(chain);
  expect((await relayer.info()).paused).toBeNull();
  await relayer.submit(withdraw(50));
  expect(chain.taken).toHaveLength(sent + 1);
}

describe("each ceiling answers paused and passes by itself", () => {
  it("gas price", async () => {
    const bench = setUp();
    bench.chain.baseFee = GWEI + 1n;
    await refusesThenRecovers(bench, /gas costs more/, (chain) => {
      chain.baseFee = GWEI / 100n;
    });
  });

  it("gas money a day", async () => {
    const bench = setUp({ maxWeiPerDay: await booking() });
    await bench.relayer.submit(withdraw(1));
    await refusesThenRecovers(bench, /today's gas money/, (chain) => {
      chain.time += DAY;
    });
  });

  it("spends an hour", async () => {
    const bench = setUp({ maxSpendsPerHour: 2 });
    await bench.relayer.submit(withdraw(1));
    await bench.relayer.submit(withdraw(2));
    await refusesThenRecovers(bench, /this hour's spends/, (chain) => {
      chain.time += HOUR;
    });
  });

  it("an empty balance", async () => {
    const bench = setUp();
    const { address } = bench.relayer;
    const full = bench.chain.wei.get(address)!;
    bench.chain.wei.set(address, 0n);
    await refusesThenRecovers(bench, /out of gas money/, (chain) => {
      chain.wei.set(address, full);
    });
  });

  it("the operator's pause file", async () => {
    const bench = setUp();
    const file = join(bench.config.stateDir, "pause");
    writeFileSync(file, "");
    await refusesThenRecovers(bench, /by the operator/, () => rmSync(file));
  });
});

describe("the ceilings hold", () => {
  it("answers a repeat while paused, for its transaction is out already", async () => {
    const { config, relayer } = setUp();
    const txHash = await relayer.submit(withdraw(1));
    writeFileSync(join(config.stateDir, "pause"), "");
    expect(await relayer.submit(withdraw(1))).toBe(txHash);
  });

  it.each<[string, () => Promise<Partial<RelayerConfig>>]>([
    ["spends an hour", async () => ({ maxSpendsPerHour: 2 })],
    ["gas money a day", async () => ({ maxWeiPerDay: (await booking()) * 2n })],
  ])(
    "%s, against calls at the same time",
    async (_: string, settings: () => Promise<Partial<RelayerConfig>>) => {
      const { chain, relayer } = setUp(await settings());
      const calls = [1, 2, 3, 4, 5].map((n) => relayer.submit(withdraw(n)));
      const answers = await Promise.allSettled(calls);
      expect(answers.filter((a) => a.status === "fulfilled")).toHaveLength(2);
      expect(chain.taken).toHaveLength(2);
    },
  );

  it("books a bound for each transaction and settles it to the real cost", async () => {
    const booked = await booking();
    const { chain, relayer, store } = setUp({
      maxWeiPerDay: (booked * 3n) / 2n,
    });
    await relayer.submit(withdraw(1));
    const [tx] = chain.taken;
    expect(booked).toBeGreaterThan(tx!.gasLimit * chain.baseFee);
    expect(booked).toBeLessThanOrEqual(tx!.gasLimit * tx!.maxFeePerGas!);
    await expect(relayer.submit(withdraw(2))).rejects.toMatchObject(PAUSED);

    chain.mine("0x1", 400_000n);
    await relayer.tend();
    expect(store.weiSince(0)).toBe(400_000n * chain.baseFee);
    await expect(relayer.submit(withdraw(2))).resolves.toMatch(/^0x/);
  });

  it("keeps its counts over a restart", async () => {
    const { relayer, restart } = setUp({ maxSpendsPerHour: 1 });
    await relayer.submit(withdraw(1));
    await expect(restart().relayer.submit(withdraw(2))).rejects.toMatchObject(
      PAUSED,
    );
  });
});
