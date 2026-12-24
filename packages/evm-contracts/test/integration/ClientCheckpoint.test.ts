import { expect } from "chai";
import { ethers } from "hardhat";
import type { TransactionRequest } from "ethers";
import { checkpointGasHeadroom } from "@hisoka/adaptors";
import { NEW_STORAGE_GAS } from "@hisoka/wallet-runtime";
import { HowlClient } from "@hisoka/wallet-runtime/client";
import {
  type ClientPool,
  clientRefusal,
  deployClientPool,
  RIVAL_SEED,
  sendingThrough,
  USER_SEED,
} from "../helpers/clientPool";

// A spend proves under the latest saved root that covers its note, and other users' deposits around the client's own
// checkpoint never stop it.
describe("The client's checkpoints under traffic", function () {
  this.timeout(3_600_000);

  let p: ClientPool;
  let rival: HowlClient;
  const recipient = ethers.Wallet.createRandom().address;
  const CHECKPOINT = ethers.id("checkpoint()").slice(0, 10);
  type Send = (
    tx: TransactionRequest,
  ) => ReturnType<ClientPool["user"]["sendTransaction"]>;

  /** A client whose checkpoint transactions go through `send`, and the number it asked to send. */
  const withCheckpoints = async (send: Send) => {
    const count = { asked: 0 };
    const signer = sendingThrough(p.user, (tx) => {
      if (String(tx.data) !== CHECKPOINT) return p.user.sendTransaction(tx);
      count.asked++;
      return send(tx);
    });
    return { client: await p.open(signer, USER_SEED), count };
  };
  const newest = async (client: HowlClient) => {
    const notes = HowlClient.unspent(await client.sync());
    return notes[notes.length - 1];
  };

  before(async function () {
    p = await deployClientPool();
    rival = await p.open(p.rival, RIVAL_SEED);
  });

  it("uses a saved root that covers the note, with newer leaves pending", async function () {
    const { client, count } = await withCheckpoints((tx) =>
      p.user.sendTransaction(tx),
    );
    await client.deposit(p.token, 100n);
    const note = await newest(client);
    await (await p.rp.pool.checkpoint()).wait();
    const [root] = await p.rp.pool.latestCheckpoint();
    await rival.deposit(p.token, 1n);
    const landed = await client.withdraw(note.leafIndex, 40n, recipient);
    expect(count.asked).to.equal(0);
    const tx = await ethers.provider.getTransaction(landed.txHash);
    const call = p.rp.pool.interface.parseTransaction({ data: tx!.data });
    expect((call!.args[1] as string[])[9]).to.equal(root);
  });

  it("lands with one leaf in front of its checkpoint, on its own gas limit", async function () {
    const { client, count } = await withCheckpoints(async (tx) => {
      await rival.deposit(p.token, 1n);
      return p.user.sendTransaction(tx);
    });
    // An even leaf count after the deposit: the leaf in front adds a hash to the checkpoint the client estimated.
    if ((await p.rp.pool.getNextLeafIndex()) % 2n === 0n)
      await rival.deposit(p.token, 1n);
    await client.deposit(p.token, 100n);
    const note = await newest(client);
    await client.withdraw(note.leafIndex, 40n, recipient);
    expect(count.asked).to.equal(1);
  });

  it("lands with a leaf in front of and behind every checkpoint", async function () {
    const { client, count } = await withCheckpoints(async (tx) => {
      await rival.deposit(p.token, 1n);
      const sent = await p.user.sendTransaction({
        ...tx,
        gasLimit: 1_000_000n,
      });
      await sent.wait();
      await rival.deposit(p.token, 1n);
      return sent;
    });
    await client.deposit(p.token, 100n);
    const note = await newest(client);
    await client.withdraw(note.leafIndex, 40n, recipient);
    expect(count.asked).to.equal(1);
  });

  it("saves the checkpoint again when it failed and the tree moved, and reports a failure that is its own", async function () {
    let failures = 1;
    let leafFirst = true;
    const { client, count } = await withCheckpoints(async (tx) => {
      if (failures === 0) return p.user.sendTransaction(tx);
      failures--;
      if (leafFirst) await rival.deposit(p.token, 1n);
      return p.user.sendTransaction({ ...tx, gasLimit: 40_000n });
    });
    await client.deposit(p.token, 100n);
    const note = await newest(client);
    await client.withdraw(note.leafIndex, 40n, recipient);
    expect(count.asked).to.equal(2);

    failures = 1;
    leafFirst = false;
    const change = await newest(client);
    const err = await clientRefusal(
      client.withdraw(change.leafIndex, 10n, recipient),
    );
    expect(err.code).to.equal("OUTCOME_UNKNOWN");
    expect(count.asked).to.equal(3);
    await client.withdraw(change.leafIndex, 10n, recipient);
  });

  it("asks once for a checkpoint the signer refuses, also when the tree moves meanwhile", async function () {
    for (const refusal of [
      Object.assign(new Error("refused"), { code: "ACTION_REJECTED" }),
      Object.assign(new Error("refused"), { error: { code: 4001 } }),
    ]) {
      const { client, count } = await withCheckpoints(async () => {
        await rival.deposit(p.token, 1n);
        throw refusal;
      });
      await client.deposit(p.token, 100n);
      const note = await newest(client);
      const err = await clientRefusal(
        client.withdraw(note.leafIndex, 40n, recipient),
      );
      expect(err.code).to.equal("DECLINED");
      expect(count.asked).to.equal(1);
    }
  });

  it("sends each transaction of its own with a quarter and 50,000 gas above the estimate, a checkpoint with its headroom and new storage on top", async function () {
    await (await p.rp.token.approve(p.config.pool, 0n)).wait();
    const spare = new Map<string, bigint>();
    const signer = sendingThrough(p.user, async (tx) => {
      const estimate = await ethers.provider.estimateGas({
        from: p.user.address,
        to: tx.to,
        data: tx.data,
      });
      spare.set(
        String(tx.data).slice(0, 10),
        BigInt(tx.gasLimit ?? 0n) - (estimate + estimate / 4n + 50_000n),
      );
      return p.user.sendTransaction(tx);
    });
    const client = await p.open(signer, USER_SEED);
    await client.deposit(p.token, 100n);
    const leaves = await p.rp.pool.getNextLeafIndex();
    await client.withdraw((await newest(client)).leafIndex, 40n, recipient);
    await client.registerAccount();
    const selector = (signature: string) => ethers.id(signature).slice(0, 10);
    expect(spare.get(selector("approve(address,uint256)"))).to.equal(0n);
    expect(spare.get(selector("register(bytes,bytes32[])"))).to.equal(0n);
    expect(spare.get(CHECKPOINT)).to.equal(
      checkpointGasHeadroom(leaves) + NEW_STORAGE_GAS,
    );
  });
});
