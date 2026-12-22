import { expect } from "chai";
import { ethers, upgrades } from "hardhat";
import { upgradeTreeProblems } from "../../scripts/check-upgrade";
import { deployDarkPoolLibraries } from "../../scripts/darkpool-libraries";
import { deployStubbedPool } from "../helpers/settlementFixtures";
import { FR } from "../helpers/statement";

async function deployImplementation(poseidon2: string): Promise<string> {
  const implementation = await (
    await ethers.getContractFactory("DarkPool", {
      libraries: await deployDarkPoolLibraries(poseidon2),
    })
  ).deploy();
  return implementation.getAddress();
}

/** Poseidon2 with the lowest bit of one round constant flipped: another hash behind the same interface. */
async function alterHash(poseidon2: string): Promise<void> {
  const code = await ethers.provider.getCode(poseidon2);
  const order = `7f${FR.toString(16)}`;
  const body = code.indexOf(order) + order.length;
  const constant = /7f[0-9a-f]{64}/.exec(code.slice(body));
  if (body < order.length || constant === null)
    throw new Error("no round constant after the field order in Poseidon2");
  const last = body + constant.index + constant[0].length - 1;
  const flipped = (parseInt(code[last], 16) ^ 1).toString(16);
  await ethers.provider.send("hardhat_setCode", [
    poseidon2,
    code.slice(0, last) + flipped + code.slice(last + 1),
  ]);
}

describe("An upgrade keeps the pool's tree hash", function () {
  it("accepts an implementation that hashes the tree as the pool does", async function () {
    const { darkPool } = await deployStubbedPool();
    const poseidon2 = await (
      await ethers.getContractFactory("Poseidon2")
    ).deploy();
    expect(
      await upgradeTreeProblems(
        await darkPool.getAddress(),
        await deployImplementation(await poseidon2.getAddress()),
      ),
    ).to.deep.equal([]);
  });

  it("refuses to install over a pool seeded with another hash, which the role check and the storage gate let through", async function () {
    const Poseidon2 = await ethers.getContractFactory("Poseidon2");
    const other = await (await Poseidon2.deploy()).getAddress();
    const { darkPool, upgrader } = await deployStubbedPool({
      beforeInitialize: alterHash,
    });
    const pool = await darkPool.getAddress();
    const candidate = await deployImplementation(other);
    const [problem, ...more] = await upgradeTreeProblems(pool, candidate);
    expect(more).to.deep.equal([]);
    expect(problem).to.contain(`pool ${pool} was not seeded with`);
    await darkPool.connect(upgrader).upgradeToAndCall(candidate, "0x");
    expect(await upgrades.erc1967.getImplementationAddress(pool)).to.equal(
      candidate,
    );
  });

  it("refuses an implementation whose own code differs in one byte", async function () {
    const { darkPool } = await deployStubbedPool();
    const poseidon2 = await (
      await (await ethers.getContractFactory("Poseidon2")).deploy()
    ).getAddress();
    const candidate = await deployImplementation(poseidon2);
    const code = ethers.getBytes(await ethers.provider.getCode(candidate));
    code[code.length >> 1] ^= 1;
    await ethers.provider.send("hardhat_setCode", [
      candidate,
      ethers.hexlify(code),
    ]);
    const problems = await upgradeTreeProblems(
      await darkPool.getAddress(),
      candidate,
    );
    expect(problems).to.have.length(1);
    expect(problems[0]).to.contain(`DarkPool at ${candidate} runs code`);
  });

  it("refuses an implementation that links a hash library this checkout did not build, and one with no code", async function () {
    const { darkPool } = await deployStubbedPool();
    const pool = await darkPool.getAddress();
    const poseidon2 = await (
      await (await ethers.getContractFactory("Poseidon2")).deploy()
    ).getAddress();
    const candidate = await deployImplementation(poseidon2);
    await alterHash(poseidon2);
    const problems = await upgradeTreeProblems(pool, candidate);
    expect(problems).to.have.length(1);
    expect(problems[0]).to.contain(`Poseidon2 at ${poseidon2} runs code`);
    const empty = ethers.Wallet.createRandom().address;
    let refusal = "";
    try {
      await upgradeTreeProblems(pool, empty);
    } catch (e: unknown) {
      refusal = e instanceof Error ? e.message : String(e);
    }
    expect(refusal).to.equal(`no code at ${empty}`);
  });
});
