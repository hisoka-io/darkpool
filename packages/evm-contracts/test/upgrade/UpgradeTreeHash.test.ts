import { expect } from "chai";
import { ethers, upgrades } from "hardhat";
import { upgradeTreeProblems } from "../../scripts/check-upgrade";
import { deployDarkPoolLibraries } from "../../scripts/darkpool-libraries";
import { replayProblems } from "../../scripts/hash-rules";
import {
  OTHER_LEAF_TAG,
  SHIFTED_LEVEL,
  deployEditedPool,
  type SourceEdit,
} from "../helpers/editedPool";
import {
  deployStubbedPool,
  type StubbedPool,
} from "../helpers/settlementFixtures";
import { FR, OPEN_CONTEXT, depositStatement } from "../helpers/statement";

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

async function deposit({ darkPool, token }: StubbedPool): Promise<void> {
  await darkPool.deposit(
    "0x",
    await depositStatement(darkPool, await token.getAddress(), 5n),
    OPEN_CONTEXT,
  );
}

async function freshImplementation(): Promise<string> {
  const poseidon2 = await (
    await ethers.getContractFactory("Poseidon2")
  ).deploy();
  return deployImplementation(await poseidon2.getAddress());
}

/** A pool filled under an edited build, against which this build is the candidate. */
async function poolUnder(edit: SourceEdit): Promise<string> {
  const f = await deployStubbedPool();
  await f.darkPool
    .connect(f.upgrader)
    .upgradeToAndCall(await deployEditedPool([edit]), "0x");
  await deposit(f);
  await deposit(f);
  return f.darkPool.getAddress();
}

async function refusalOf(attempt: Promise<unknown>): Promise<string> {
  try {
    await attempt;
  } catch (e: unknown) {
    return e instanceof Error ? `${e.name}: ${e.message}` : String(e);
  }
  return "";
}

describe("An upgrade saves the roots the pool would have saved", function () {
  it("accepts this build over pending leaves, and leaves the pool as it was", async function () {
    const f = await deployStubbedPool();
    const pool = await f.darkPool.getAddress();
    await deposit(f);
    await deposit(f);
    const before = await upgrades.erc1967.getImplementationAddress(pool);
    const root = await f.darkPool.getCurrentRoot();
    expect(
      await upgradeTreeProblems(pool, await freshImplementation()),
    ).to.deep.equal([]);
    expect(await upgrades.erc1967.getImplementationAddress(pool)).to.equal(
      before,
    );
    expect(await f.darkPool.getCurrentRoot()).to.equal(root);
    expect(await f.darkPool.getNextLeafIndex()).to.equal(3n);
  });

  it("refuses this build on a pool whose nodes take another level word, on the pending leaves already", async function () {
    const problems = await upgradeTreeProblems(
      await poolUnder(SHIFTED_LEVEL),
      await freshImplementation(),
    );
    expect(problems).to.have.length(4);
    expect(problems[0]).to.match(
      /^upgraded, live tree: the root after the pending leaves is 0x[0-9a-f]{64} under /,
    );
    expect(problems[3]).to.match(
      /^upgraded in an escrow, every level tree: the root after the posting is /,
    );
  });

  it("refuses this build on a pool whose leaves take another tag: a posting's leaf moves, and an escrow paid before the upgrade no longer completes", async function () {
    const problems = await upgradeTreeProblems(
      await poolUnder(OTHER_LEAF_TAG),
      await freshImplementation(),
    );
    expect(problems).to.have.length(4);
    expect(problems[0]).to.match(
      /^upgraded, live tree: the root after the posting is /,
    );
    expect(problems[1]).to.match(
      /^upgraded in an escrow, live tree: the step completePosting, .* reverts under 0x[0-9a-fA-F]{40} with PostingNotOpen\(/,
    );
  });

  it("answers for a hard-paused pool, and one whose exits are suspended under a failover", async function () {
    const f = await deployStubbedPool();
    const pool = await f.darkPool.getAddress();
    await deposit(f);
    const candidate = await freshImplementation();
    await f.darkPool.connect(f.hardPauser).hardPause();
    expect(await upgradeTreeProblems(pool, candidate)).to.deep.equal([]);
    expect(await f.darkPool.paused()).to.equal(true);

    // closureEndsAt (64 bits), then the suspension mask (16), then the failover keystore.
    const closureSlot =
      0xe56f879965d8f3588420e15bd3a69e1f1f7a422f8848a47068e934c2acdd9503n;
    const endsAt = BigInt(await ethers.provider.getStorage(pool, closureSlot));
    const successor = await (
      await ethers.getContractFactory("RevertingVerifier")
    ).deploy();
    await ethers.provider.send("hardhat_setStorageAt", [
      pool,
      ethers.toBeHex(closureSlot, 32),
      ethers.toBeHex(
        endsAt |
          (0xffffn << 64n) |
          (BigInt(await successor.getAddress()) << 80n),
        32,
      ),
    ]);
    expect((await f.darkPool.spendContext())[0]).to.equal(
      await successor.getAddress(),
    );
    expect(await upgradeTreeProblems(pool, candidate)).to.deep.equal([]);
  });

  it("fails, and accepts nothing, when the pool refuses the replay", async function () {
    const f = await deployStubbedPool();
    const pool = await f.darkPool.getAddress();
    const candidate = await freshImplementation();
    const nextLeafSlot =
      0xbdd00c81e71bd165e3ff2099ca204334ffd58a8d7225a33b4761542b7a86e202n;
    await ethers.provider.send("hardhat_setStorageAt", [
      pool,
      ethers.toBeHex(nextLeafSlot, 32),
      ethers.toBeHex(2n ** 32n - 1n, 32),
    ]);
    expect(await refusalOf(upgradeTreeProblems(pool, candidate))).to.match(
      /^ReplayUnavailableError: cannot tell which roots pool .* the step deposit reverts with TreeReservedForExits\(\)$/,
    );
  });

  it("fails, and accepts nothing, on a node that ignores or refuses state overrides", async function () {
    const { darkPool } = await deployStubbedPool();
    const pool = await darkPool.getAddress();
    const candidate = await freshImplementation();
    const send = ethers.provider.send.bind(ethers.provider);
    try {
      ethers.provider.send = async (method: string, params?: unknown[]) =>
        send(method, method === "eth_call" ? params?.slice(0, 2) : params);
      expect(await refusalOf(replayProblems(pool, candidate))).to.contain(
        "ReplayUnavailableError: the node ignored the state overrides",
      );
      ethers.provider.send = async (method: string, params?: unknown[]) => {
        if (method === "eth_call" && (params?.length ?? 0) > 2)
          throw new Error("too many arguments, want at most 2");
        return send(method, params);
      };
      expect(await refusalOf(replayProblems(pool, candidate))).to.contain(
        "ReplayUnavailableError: the node refused the replay",
      );
    } finally {
      ethers.provider.send = send;
    }
  });

  it("refuses once the kernel is frozen, since no upgrade can land", async function () {
    const { darkPool } = await deployStubbedPool();
    const pool = await darkPool.getAddress();
    const kernelSlot =
      0xe56f879965d8f3588420e15bd3a69e1f1f7a422f8848a47068e934c2acdd9501n;
    await ethers.provider.send("hardhat_setStorageAt", [
      pool,
      ethers.toBeHex(kernelSlot, 32),
      ethers.toBeHex(1n, 32),
    ]);
    const problems = await replayProblems(pool, await freshImplementation());
    expect(problems).to.have.length(4);
    for (const problem of problems)
      expect(problem).to.contain("KernelUpgradesFrozen()");
  });
});
