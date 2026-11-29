import { expect } from "chai";
import { ethers } from "hardhat";
import { randomBytes } from "crypto";
import { Base8, addPoint, mulPointEscalar } from "@zk-kit/baby-jubjub";
import { Poseidon, toFr } from "@hisoka/wallets";
import type { BreakGlassCostHarness } from "../../typechain-types";

// BREAK_GLASS_BENCH=1 npx hardhat test test/benchmark/BreakGlassCost.bench.ts
// Prices a proof-free exit of one note on today's format: leaf recompute, depth-32 LeanIMT walk, nullifier and owner
// hashes, and a BabyJubJub Schnorr check, all in Solidity, against TS references for every value it checks.
const run = process.env.BREAK_GLASS_BENCH ? describe : describe.skip;

const SUBORDER =
  2736030358979909402780800718157159386076813972158567259200215660948447373041n;
const BN254_FR =
  21888242871839275222246405745257275088548364400416034343698204186575808495617n;
const DEPTH = 32;

const randomBelow = (bound: bigint): bigint =>
  (BigInt("0x" + randomBytes(32).toString("hex")) % (bound - 1n)) + 1n;
const hash = async (inputs: bigint[]): Promise<bigint> =>
  (await Poseidon.hash(inputs.map((v) => toFr(v)))).toBigInt();

async function deployHarness(): Promise<BreakGlassCostHarness> {
  const pos = await (await ethers.getContractFactory("Poseidon2")).deploy();
  return (await (
    await ethers.getContractFactory("BreakGlassCostHarness", {
      libraries: { Poseidon2: await pos.getAddress() },
    })
  ).deploy()) as unknown as BreakGlassCostHarness;
}

async function exitCase(harness: BreakGlassCostHarness, levels: number) {
  const [, recipient] = await ethers.getSigners();
  const sk = randomBelow(SUBORDER);
  const pk = mulPointEscalar(Base8, sk);
  const owner = await hash([pk[0], pk[1]]);
  const psi = randomBelow(BN254_FR);
  const note: bigint[] = [1n, 0xabcdn, 0n, 0n, 1000n, owner, psi, 7n];
  const leaf = await hash(note);
  const leafIndex = (1n << BigInt(levels)) - 1n;
  const siblings = Array.from({ length: DEPTH }, (_, i) =>
    i < levels ? randomBelow(BN254_FR) : 0n,
  );
  let node = leaf;
  for (let i = 0; i < DEPTH; i++) {
    if (siblings[i] === 0n) continue;
    node = await hash([siblings[i], node, BigInt(i)]);
  }
  await (await harness.setKnownRoot(ethers.toBeHex(node, 32))).wait();
  const nullifier = await hash([psi, leafIndex]);
  const chainId = (await ethers.provider.getNetwork()).chainId;
  const k = randomBelow(SUBORDER);
  const r = mulPointEscalar(Base8, k);
  const c =
    (await hash([
      r[0],
      r[1],
      pk[0],
      pk[1],
      nullifier,
      BigInt(recipient.address),
      chainId,
    ])) % SUBORDER;
  const s = (k + c * sk) % SUBORDER;
  const sum = addPoint(r, mulPointEscalar(pk, c));
  expect(mulPointEscalar(Base8, s)).to.deep.equal(sum);
  const args: [
    bigint[],
    bigint,
    bigint[],
    [bigint, bigint],
    [bigint, bigint],
    bigint,
    string,
  ] = [
    note,
    leafIndex,
    siblings,
    [pk[0], pk[1]],
    [r[0], r[1]],
    s,
    recipient.address,
  ];
  expect(await harness.exit.staticCall(...args)).to.equal(
    ethers.toBeHex(nullifier, 32),
  );
  const exitGas = (await (await harness.exit(...args)).wait())!.gasUsed;
  const sigGas = await harness.verifySchnorr.estimateGas(
    [pk[0], pk[1]],
    [r[0], r[1]],
    s,
    c,
  );
  await expect(harness.exit(...args)).to.be.revertedWith("spent");
  return { exitGas, sigGas };
}

run("Break-glass exit: on-chain cost on today's note format", function () {
  it("scalarMul agrees with @zk-kit/baby-jubjub", async function () {
    const harness = await deployHarness();
    for (let i = 0; i < 3; i++) {
      const k = randomBelow(SUBORDER);
      const [x, y] = await harness.scalarMul(Base8[0], Base8[1], k);
      expect([x, y]).to.deep.equal(mulPointEscalar(Base8, k));
    }
  });

  it("one exit with every sibling nonzero (depth 32) and with 20 (about a million notes)", async function () {
    const harness = await deployHarness();
    const report: Record<string, string> = {};
    for (const levels of [32, 20]) {
      const { exitGas, sigGas } = await exitCase(harness, levels);
      report[`exit_levels_${levels}`] = exitGas.toString();
      report[`schnorr_tx_estimate_levels_${levels}`] = sigGas.toString();
    }
    console.log(`BREAK_GLASS_GAS ${JSON.stringify(report)}`);
  });

  it("refuses a forged signature", async function () {
    const harness = await deployHarness();
    const sk = randomBelow(SUBORDER);
    const pk = mulPointEscalar(Base8, sk);
    const k = randomBelow(SUBORDER);
    const r = mulPointEscalar(Base8, k);
    const c = randomBelow(SUBORDER);
    const s = (k + c * sk) % SUBORDER;
    expect(
      await harness.verifySchnorr([pk[0], pk[1]], [r[0], r[1]], s, c),
    ).to.equal(true);
    expect(
      await harness.verifySchnorr(
        [pk[0], pk[1]],
        [r[0], r[1]],
        (s + 1n) % SUBORDER,
        c,
      ),
    ).to.equal(false);
    expect(
      await harness.verifySchnorr([pk[0], pk[1]], [r[0], r[1]], s, c + 1n),
    ).to.equal(false);
  });
});
