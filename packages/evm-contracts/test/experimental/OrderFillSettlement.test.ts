import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { expect } from "chai";
import { ethers } from "hardhat";
import { loadFixture, time } from "@nomicfoundation/hardhat-network-helpers";
import {
  NO_BOUND,
  deployController,
  deployStubbedPool,
  stubDeposit,
} from "../helpers/settlementFixtures";
import {
  ORDER_FILL_CIRCUIT_SHA256,
  ORDER_FILL_ORDER_LEAF,
  ORDER_FILL_PROOF,
  ORDER_FILL_PUBLIC_INPUTS,
  ORDER_FILL_TAKER_LEAF,
} from "./orderFillGolden";
import { minedReceipt } from "./receipts";
import type { OrderFillSettlement } from "../../typechain-types";

const PI = [...ORDER_FILL_PUBLIC_INPUTS];
const ORDER_NF = PI[3];
const TAKER_NF = PI[4];
const ROOT = PI[5];
const OUTPUTS = 4;
const OUTPUT_WORDS = 9;
const FIRST_OUTPUT = 6;
// Genesis at 0, the order at 1, the taker's note at 2: the fill's outputs start at leaf 3.
const FIRST_OUTPUT_LEAF = 3n;
const LOSER_GAS_LIMIT = 3_000_000n;
const CIRCUIT_SOURCE = join(
  __dirname,
  "../../../circuits-experimental/order_fill/src/main.nr",
);

async function deployOrderFillFixture() {
  const pool = await deployStubbedPool();
  const verifier = await (
    await ethers.getContractFactory(
      "contracts/experimental/OrderFillVerifier.sol:HonkVerifier",
    )
  ).deploy();
  const verifierAddress = await verifier.getAddress();
  const module = (await (
    await ethers.getContractFactory("OrderFillSettlement")
  ).deploy(await pool.darkPool.getAddress())) as unknown as OrderFillSettlement;
  await pool.darkPool
    .connect(pool.upgrader)
    .registerSettlementModule(
      await module.getAddress(),
      verifierAddress,
      2,
      4,
      0,
      0,
      NO_BOUND,
    );
  // A bare forwarder on the same verifier: DarkPool's post-verify nullifier check is its only race guard.
  const bare = await deployController(pool.darkPool);
  await pool.darkPool
    .connect(pool.upgrader)
    .registerSettlementModule(
      await bare.getAddress(),
      verifierAddress,
      2,
      4,
      0,
      0,
      NO_BOUND,
    );
  await stubDeposit(pool.darkPool, pool.token, ORDER_FILL_ORDER_LEAF);
  await stubDeposit(pool.darkPool, pool.token, ORDER_FILL_TAKER_LEAF);
  return { ...pool, module, bare };
}

describe("Experimental: order notes through the settlement hook (real proof)", function () {
  this.timeout(300_000);

  // CI never compiles the experimental circuit, so a source edit must fail here until golden.sh re-runs.
  it("was generated from the committed order_fill circuit source", function () {
    const digest = createHash("sha256")
      .update(readFileSync(CIRCUIT_SOURCE))
      .digest("hex");
    expect(digest).to.equal(ORDER_FILL_CIRCUIT_SHA256);
  });

  it("settles a real fill: both nullifiers, then the four notes in vector order", async function () {
    const { darkPool, module } = await loadFixture(deployOrderFillFixture);
    expect(await darkPool.isKnownRoot(ROOT)).to.equal(true);

    const tx = module.fill(ORDER_FILL_PROOF, PI);
    await expect(tx).to.emit(darkPool, "NullifierSpent").withArgs(ORDER_NF);
    await expect(tx).to.emit(darkPool, "NullifierSpent").withArgs(TAKER_NF);
    await expect(tx)
      .to.emit(module, "OrderFilled")
      .withArgs(ORDER_NF, TAKER_NF);
    const receipt = await (await tx).wait();
    const notes = receipt!.logs
      .map((log) => {
        try {
          return darkPool.interface.parseLog(log);
        } catch {
          return null;
        }
      })
      .filter((log) => log?.name === "NewNote");
    expect(notes).to.have.length(OUTPUTS);
    for (let i = 0; i < OUTPUTS; i++) {
      const base = FIRST_OUTPUT + OUTPUT_WORDS * i;
      expect(notes[i]!.args.leafIndex).to.equal(FIRST_OUTPUT_LEAF + BigInt(i));
      expect(notes[i]!.args.commitment).to.equal(PI[base]);
      expect(notes[i]!.args.ephemeralPK_x).to.equal(BigInt(PI[base + 1]));
      expect([...notes[i]!.args.packedCiphertext]).to.deep.equal(
        PI.slice(base + 2, base + OUTPUT_WORDS),
      );
    }
    expect(await darkPool.isNullifierSpent(ORDER_NF)).to.equal(true);
    expect(await darkPool.isNullifierSpent(TAKER_NF)).to.equal(true);
    expect(await darkPool.getNextLeafIndex()).to.equal(
      FIRST_OUTPUT_LEAF + BigInt(OUTPUTS),
    );
  });

  it("rejects a replay at the module, before DarkPool verifies", async function () {
    const { module } = await loadFixture(deployOrderFillFixture);
    await (await module.fill(ORDER_FILL_PROOF, PI)).wait();
    await expect(module.fill(ORDER_FILL_PROOF, PI))
      .to.be.revertedWithCustomError(module, "NoteAlreadySpent")
      .withArgs(ORDER_NF);
  });

  it("rejects the real proof under a tampered vector", async function () {
    const { module } = await loadFixture(deployOrderFillFixture);
    for (const index of [3, 6, 15, 40]) {
      const tampered = [...PI];
      tampered[index] = ethers.zeroPadValue(
        ethers.toBeHex(BigInt(PI[index]) ^ 1n),
        32,
      );
      await expect(module.fill(ORDER_FILL_PROOF, tampered)).to.be.reverted;
    }
  });

  it("refuses a fill that lands after its proof timestamp", async function () {
    const { darkPool, module } = await loadFixture(deployOrderFillFixture);
    await time.setNextBlockTimestamp(BigInt(PI[2]) + 1n);
    await expect(
      module.fill(ORDER_FILL_PROOF, PI),
    ).to.be.revertedWithCustomError(darkPool, "TimestampInvalid");
  });

  it("charges a race loser a fraction of the winner's gas, and less than a bare forwarder", async function () {
    const { module, bare, darkPool } = await loadFixture(
      deployOrderFillFixture,
    );
    const winner = await minedReceipt(() => module.fill(ORDER_FILL_PROOF, PI));
    expect(winner.status).to.equal(1);
    const loser = await minedReceipt(() =>
      module.fill(ORDER_FILL_PROOF, PI, { gasLimit: LOSER_GAS_LIMIT }),
    );
    expect(loser.status).to.equal(0);
    const bareLoser = await minedReceipt(() =>
      bare.settle(ORDER_FILL_PROOF, PI, { gasLimit: LOSER_GAS_LIMIT }),
    );
    expect(bareLoser.status).to.equal(0);
    await expect(
      bare.settle(ORDER_FILL_PROOF, PI),
    ).to.be.revertedWithCustomError(darkPool, "NullifierAlreadySpent");

    const rows: [string, bigint][] = [
      ["fill (winner), 4 inserts near an empty tree", winner.gasUsed],
      ["race loser through OrderFillSettlement", loser.gasUsed],
      ["race loser through a bare forwarder", bareLoser.gasUsed],
    ];
    console.log(
      "\n" +
        rows
          .map(([k, v]) => `| ${k.padEnd(48)} | ${v.toString().padStart(9)} |`)
          .join("\n"),
    );
    expect(loser.gasUsed * 2n).to.be.lessThan(winner.gasUsed);
    expect(loser.gasUsed).to.be.lessThan(bareLoser.gasUsed);
  });
});
