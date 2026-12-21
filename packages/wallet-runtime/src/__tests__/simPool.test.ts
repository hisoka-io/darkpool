import { describe, expect, it } from "vitest";
import { Wallet } from "ethers";
import { SeedRoot } from "@hisoka/wallets/keys";
import { HowlClient } from "../client/index.js";
import {
  SIM_CHAIN_ID,
  SIM_KEYSTORE,
  SIM_POOL,
  SIM_START_BLOCK,
  SIM_TOKEN,
  SimChain,
  SimNode,
  simProver,
} from "./fixtures/simPool.js";

const PHRASE =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

describe("the simulated pool", () => {
  it("carries the client through every note action, and the wallet restores from its logs", async () => {
    const chain = await SimChain.start();
    const signer = Wallet.createRandom();
    chain.mint(SIM_TOKEN, signer.address, 1_000n);
    const node = new SimNode(chain);
    const client = await HowlClient.open({
      provider: node,
      signer: signer.connect(node),
      config: {
        chainId: SIM_CHAIN_ID,
        pool: SIM_POOL,
        keystore: SIM_KEYSTORE,
        startBlock: SIM_START_BLOCK,
      },
      seed: await SeedRoot.fromMnemonic(PHRASE),
      prover: simProver,
      logSpan: 1_000,
      receiptPollMs: 1,
      receiptTimeoutMs: 2_000,
      log: () => undefined,
    });
    await client.deposit(SIM_TOKEN, 100n);
    const state = await client.sync();
    const [shielded] = HowlClient.unspent(state);
    const own = await client.nextAddress(state);
    await client.transfer(shielded.leafIndex, own.address, 30n, [1n, 2n]);
    const paid = HowlClient.unspent(await client.sync());
    expect(paid.map((n) => n.note.value).sort()).toEqual([30n, 70n]);
    const change = paid.find((n) => n.note.value === 70n);
    const split = await client.split(change?.leafIndex ?? 0n, 20n);
    expect(split.minted.map((m) => m.value)).toEqual([20n, 50n]);
    const parts = HowlClient.unspent(await client.sync()).filter(
      (n) => n.note.value !== 30n,
    );
    await client.join(parts[0].leafIndex, parts[1].leafIndex);
    const joined = HowlClient.unspent(await client.sync()).find(
      (n) => n.note.value === 70n,
    );
    const to = Wallet.createRandom().address;
    await client.withdraw(joined?.leafIndex ?? 0n, 60n, to);
    expect(chain.balanceOf(SIM_TOKEN, to)).toBe(60n);
    expect(
      HowlClient.unspent(await client.sync())
        .map((n) => n.note.value)
        .sort(),
    ).toEqual([10n, 30n]);
  });
});
