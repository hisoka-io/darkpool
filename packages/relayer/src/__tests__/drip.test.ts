import { parseEther } from "ethers";
import { afterEach, describe, expect, it } from "vitest";
import { RpcError } from "../rpc.js";
import {
  ALICE,
  BOB,
  DAY,
  DRIP,
  GWEI,
  removeTempDirs,
  setUp,
  withdraw,
} from "./fakeChain.js";

afterEach(removeTempDirs);

const bare = (address: string) => address.slice(2).toLowerCase();

describe("test money", () => {
  it("gives the token and ETH once, and refuses the address after", async () => {
    const { chain, relayer, restart } = setUp();
    const hashes = await relayer.drip({ address: ALICE });
    expect(chain.taken.map((tx) => tx.hash)).toEqual(hashes);
    chain.mine();
    expect(chain.units.get(ALICE)).toBe(DRIP.tokenAmount);
    expect(chain.wei.get(ALICE)).toBe(DRIP.wei);

    chain.units.set(ALICE, 0n);
    chain.wei.set(ALICE, 0n);
    const refused = { error: "already-given", httpStatus: 409 };
    for (const one of [relayer, restart().relayer])
      for (const address of [ALICE, ALICE.toLowerCase()])
        await expect(one.drip({ address })).rejects.toMatchObject(refused);
    expect(chain.taken).toHaveLength(2);
  });

  it("gives once to an address that asks twice at the same time", async () => {
    const { chain, relayer } = setUp();
    const answers = await Promise.allSettled([
      relayer.drip({ address: ALICE }),
      relayer.drip({ address: ALICE.toLowerCase() }),
    ]);
    expect(answers.map((a) => a.status).sort()).toEqual([
      "fulfilled",
      "rejected",
    ]);
    expect(chain.taken).toHaveLength(2);
  });

  it.each([
    ["ETH", "wei", "units"],
    ["the token", "units", "wei"],
  ] as const)(
    "gives an address that holds %s the other half alone, once",
    async (_: string, held: "wei" | "units", missing: "wei" | "units") => {
      const { chain, relayer } = setUp();
      chain[held].set(ALICE, 10n ** 18n);
      await expect(relayer.drip({ address: ALICE })).resolves.toHaveLength(1);
      chain.mine();
      expect(chain[held].get(ALICE)).toBe(10n ** 18n);
      expect(chain[missing].get(ALICE)).toBe(
        missing === "wei" ? DRIP.wei : DRIP.tokenAmount,
      );
      await expect(relayer.drip({ address: ALICE })).rejects.toMatchObject({
        error: "already-given",
      });
    },
  );

  it("allows each half the gas the chain asks for, and a quarter more", async () => {
    const { chain, relayer } = setUp();
    await relayer.drip({ address: ALICE });
    expect(chain.taken.map((tx) => tx.gasLimit)).toEqual([259_238n, 259_238n]);
  });

  it.each([
    [GWEI / 1_000n, parseEther("0.0002")],
    [GWEI / 20n, parseEther("0.0004")],
    [GWEI / 2n, parseEther("0.001")],
  ])(
    "its ETH follows the base fee within bounds: at %i wei it is %i",
    async (base: bigint, gift: bigint) => {
      const { chain, relayer } = setUp();
      chain.baseFee = base;
      expect((await relayer.info()).drip!.wei).toBe(gift.toString());
      await relayer.drip({ address: ALICE });
      expect(chain.taken[1]!.value).toBe(gift);
    },
  );

  it("gives once more when a gift reverted, and no third time", async () => {
    const { chain, relayer, restart } = setUp();
    for (const open of [() => relayer, () => restart().relayer]) {
      const again = open();
      await expect(again.drip({ address: ALICE })).resolves.toHaveLength(2);
      chain.mine("0x0");
      await again.tend();
    }
    await expect(
      restart().relayer.drip({ address: ALICE }),
    ).rejects.toMatchObject({ error: "already-given" });
    expect(restart().store.dripsSince(0)).toBe(2);
  });

  it("refuses an address that holds both", async () => {
    const { chain, relayer } = setUp();
    chain.wei.set(ALICE, DRIP.wei);
    chain.units.set(ALICE, 1n);
    await expect(relayer.drip({ address: ALICE })).rejects.toMatchObject({
      error: "holds-money",
    });
    expect(chain.taken).toEqual([]);
  });

  it("stops at the number a day and goes on the next day", async () => {
    const { chain, relayer } = setUp({ drip: { ...DRIP, perDay: 1 } });
    expect((await relayer.info()).drip?.left).toBe(1);
    await relayer.drip({ address: ALICE });
    expect((await relayer.info()).drip?.left).toBe(0);
    await expect(relayer.drip({ address: BOB })).rejects.toMatchObject({
      error: "used-up-today",
      httpStatus: 429,
    });
    chain.time += DAY;
    await expect(relayer.drip({ address: BOB })).resolves.toHaveLength(2);
  });

  it("keeps the number a day against addresses that ask at the same time", async () => {
    const { chain, relayer } = setUp({ drip: { ...DRIP, perDay: 1 } });
    await Promise.allSettled([
      relayer.drip({ address: ALICE }),
      relayer.drip({ address: BOB }),
    ]);
    expect(chain.taken).toHaveLength(2);
  });

  it("keeps the ETH set aside for spends", async () => {
    const { chain, relayer } = setUp();
    chain.wei.set(relayer.address, DRIP.keepWei + DRIP.wei - 1n);
    await expect(relayer.drip({ address: ALICE })).rejects.toMatchObject({
      error: "used-up",
    });
    chain.wei.set(relayer.address, DRIP.keepWei + DRIP.wei);
    await expect(relayer.drip({ address: ALICE })).resolves.toHaveLength(2);
  });

  it("is used up when the token runs out", async () => {
    const { chain, relayer } = setUp();
    chain.units.set(relayer.address, DRIP.tokenAmount - 1n);
    expect((await relayer.info()).drip?.left).toBe(0);
    await expect(relayer.drip({ address: ALICE })).rejects.toMatchObject({
      error: "used-up",
      httpStatus: 429,
    });
    expect(chain.taken).toEqual([]);
  });

  it("lets an address ask again when nothing was sent to it", async () => {
    const { chain, relayer } = setUp();
    chain.refuses = new RpcError(-32000, "txpool is full");
    await expect(relayer.drip({ address: ALICE })).rejects.toMatchObject({
      error: "trouble",
    });
    chain.refuses = null;
    await expect(relayer.drip({ address: ALICE })).resolves.toHaveLength(2);
  });

  it.each([null, {}, { address: 7 }, { address: "0x12" }])(
    "refuses %j, which names no address",
    async (body: unknown) => {
      const { chain, relayer } = setUp();
      await expect(relayer.drip(body)).rejects.toMatchObject({
        error: "bad-address",
        httpStatus: 422,
      });
      expect(chain.asked).toEqual([]);
    },
  );

  it("says so when the service gives none", async () => {
    const { relayer } = setUp({ drip: null });
    expect((await relayer.info()).drip).toBeNull();
    await expect(relayer.drip({ address: ALICE })).rejects.toMatchObject({
      error: "no-drip",
    });
  });
});

describe("the record of who had test money", () => {
  it("holds no address in clear once the money landed", async () => {
    const { chain, relayer, stateFile } = setUp();
    await relayer.drip({ address: ALICE });
    chain.mine();
    await relayer.tend();
    chain.time += 121_000;
    await relayer.tend();
    expect(Object.keys(JSON.parse(stateFile()).drips)).toHaveLength(1);
    expect(stateFile().toLowerCase()).not.toContain(bare(ALICE));
  });

  it("keeps the signed gift until it landed, so a restart can send it again", async () => {
    const { chain, restart } = setUp();
    const { broadcast } = chain;
    let lost = true;
    Object.assign(chain, {
      broadcast: async (raw: string) => (lost ? undefined : broadcast(raw)),
    });
    const first = restart().relayer;
    await first.drip({ address: ALICE });
    await first.submit(withdraw(1));
    expect(chain.taken).toEqual([]);
    lost = false;
    const again = restart().relayer;
    chain.time += 31_000;
    await again.tend();
    expect(chain.taken.map((tx) => tx.nonce).sort()).toEqual([0, 1, 2]);
  });

  it("blinds the same address differently in each folder", async () => {
    const [one, two] = [setUp(), setUp()];
    for (const { relayer } of [one, two])
      await relayer.drip({ address: ALICE });
    const [a, b] = [one, two].map((s) => JSON.parse(s.stateFile()).drips);
    expect(Object.keys(a)).not.toEqual(Object.keys(b));
  });
});
