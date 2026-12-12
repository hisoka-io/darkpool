import { expect } from "chai";
import { ethers } from "hardhat";
import type { HardhatEthersSigner } from "@nomicfoundation/hardhat-ethers/signers";
import { SeedRoot } from "@hisoka/wallets/keys";
import {
  type ClientProvider,
  HowlClient,
  type PathReport,
  type PoolConfig,
  runUserPath,
} from "@hisoka/wallet-runtime/client";
import { LOCAL_PROVER } from "../../scripts/howl-client";
import { RealProofPool } from "../helpers/realProofPool";

// The client a testnet user runs, on a real pool with real proofs: deposit, a transfer to a diversified address,
// split, join, withdraw, a keystore-account spend, then a wipe and a seed-only restore that spends a restored note.
// Then the pool fails over to a keystore seeded from the live one, and the same path runs again: the account the
// first run registered is restored from both keystores and its note spends under the successor.

const SEED = "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong";
const C_SECRET = 0x0c0ffee5eedn;
const LOG_SPAN = 64;
const AMOUNT = 1_000n;

describe("User path client on a real pool, before and after a keystore failover", function () {
  this.timeout(3_600_000);

  let rp: RealProofPool;
  let user: HardhatEthersSigner;
  let upgrader: HardhatEthersSigner;
  let config: PoolConfig;
  let first: PathReport;
  const recipient = ethers.Wallet.createRandom().address;

  const open = async () =>
    HowlClient.open({
      provider: ethers.provider as unknown as ClientProvider,
      signer: user,
      config,
      seed: await SeedRoot.fromMnemonic(SEED),
      prover: LOCAL_PROVER,
      logSpan: LOG_SPAN,
      receiptPollMs: 50,
      receiptTimeoutMs: 120_000,
      log: () => undefined,
    });

  const run = async () =>
    runUserPath(
      await open(),
      open,
      { token: await rp.token.getAddress(), amount: AMOUNT, recipient },
      () => undefined,
    );

  before(async function () {
    let pauser: HardhatEthersSigner;
    let hardPauser: HardhatEthersSigner;
    [user, pauser, upgrader, , hardPauser] = await ethers.getSigners();
    const startBlock = await ethers.provider.getBlockNumber();
    rp = await RealProofPool.deploy({
      admin: user,
      pauser,
      upgrader,
      hardPauser,
      complianceSecret: C_SECRET,
    });
    config = {
      chainId: rp.chainId,
      pool: rp.addresses.pool,
      keystore: rp.addresses.keystore,
      startBlock,
    };
  });

  it("runs the whole path and restores every note and the account from the seed alone", async function () {
    const paidOut = await rp.token.balanceOf(recipient);
    first = await run();
    expect(first.steps.map((s) => s.name)).to.deep.equal([
      "deposit",
      "transfer",
      "split",
      "join",
      "withdraw",
      "register account",
      "deposit to the account",
      "withdraw from the account",
      "split a restored note",
    ]);
    expect(first.spendKeystore).to.equal(rp.addresses.keystore);
    expect(first.checks).to.have.length(3);
    expect(first.restored.keystoreAccounts).to.deep.equal([
      {
        keystore: rp.addresses.keystore,
        heldIn: rp.addresses.keystore,
        slot: first.restored.keystoreAccounts[0].slot,
      },
    ]);
    expect((await rp.token.balanceOf(recipient)) - paidOut).to.equal(
      AMOUNT / 8n + AMOUNT / 8n,
    );
  });

  it("after a failover to a seeded keystore, restores the account from both keystores and spends its note under the successor", async function () {
    const seedRoot = await rp.keystore.currentRoot();
    const successor = await (
      await ethers.getContractFactory("SeededKeystore")
    ).deploy(
      await rp.keystore.registerVerifier(),
      await rp.keystore.rotateVerifier(),
      await rp.keystore.rootWindow(),
      rp.addresses.keystore,
      seedRoot,
    );
    const successorAddr = await successor.getAddress();
    await (
      await rp.pool.connect(upgrader).failoverKeystore(successorAddr)
    ).wait();
    expect((await rp.pool.spendContext())[0]).to.equal(successorAddr);

    const second = await run();
    expect(second.spendKeystore).to.equal(successorAddr);
    expect(second.steps.map((s) => s.name)).to.include(
      "withdraw from an earlier account",
    );
    expect(second.checks[0]).to.match(
      new RegExp(`^spent account note \\d+ under keystore ${successorAddr}$`),
    );
    const slot = first.restored.keystoreAccounts[0].slot;
    expect(
      second.restored.keystoreAccounts.filter((k) => k.slot === slot),
    ).to.deep.equal([
      { keystore: rp.addresses.keystore, heldIn: rp.addresses.keystore, slot },
      { keystore: rp.addresses.keystore, heldIn: successorAddr, slot },
    ]);
    expect(
      second.restored.keystoreAccounts.filter(
        (k) => k.keystore === successorAddr,
      ),
    ).to.have.length(1);
  });
});
