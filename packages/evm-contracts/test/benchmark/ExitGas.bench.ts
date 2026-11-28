import { ethers } from "hardhat";
import { Base8, mulPointEscalar } from "@zk-kit/baby-jubjub";
import { loadFixture } from "@nomicfoundation/hardhat-network-helpers";
import { b32, deployStubbedPool } from "../helpers/settlementFixtures";
import { COMPLIANCE_PK } from "../helpers/fixtures";

// EXIT_GAS_BENCH=1 npx hardhat test test/benchmark/ExitGas.bench.ts
// Contract-side overhead of the pause and hatch checks: every circuit sits on the accept-all StubVerifier, so the
// verifier's cost drops out and a fixed action sequence on a fresh tree gives a like-for-like delta between builds.
const run = process.env.EXIT_GAS_BENCH ? describe : describe.skip;

const leafWord = (n: bigint): string => b32(0x1000n + n);

run("Exit hatch: stub-verified gas per action", function () {
  it("deposit, transfer, withdraw, the hatch under a soft pause, then memo claims", async function () {
    const { darkPool, token, admin, pauser, user } =
      await loadFixture(deployStubbedPool);
    const asset = ethers.zeroPadValue(await token.getAddress(), 32);
    const gas: Record<string, string> = {};

    const deposit = new Array<string>(13).fill(b32(0n));
    deposit[0] = b32(COMPLIANCE_PK[0]);
    deposit[1] = b32(COMPLIANCE_PK[1]);
    deposit[2] = leafWord(1n);
    deposit[4] = b32(1000n);
    deposit[5] = asset;
    const dep = await (
      await darkPool.connect(admin).deposit("0x", deposit)
    ).wait();
    gas.deposit = dep!.gasUsed.toString();

    const transfer = new Array<string>(24).fill(b32(0n));
    transfer[0] = b32(COMPLIANCE_PK[0]);
    transfer[1] = b32(COMPLIANCE_PK[1]);
    transfer[2] = b32(0xaa01n);
    transfer[3] = await darkPool.getCurrentRoot();
    transfer[4] = leafWord(2n);
    transfer[15] = leafWord(3n);
    const trf = await (
      await darkPool.connect(admin).privateTransfer("0x", transfer)
    ).wait();
    gas.transfer = trf!.gasUsed.toString();

    const withdrawInputs = async (
      nullifier: bigint,
      leaf: bigint,
      value: bigint,
    ) => {
      const pi = new Array<string>(17).fill(b32(0n));
      pi[0] = b32(value);
      pi[1] = ethers.zeroPadValue(user.address, 32);
      pi[3] = b32(COMPLIANCE_PK[0]);
      pi[4] = b32(COMPLIANCE_PK[1]);
      pi[5] = b32(nullifier);
      pi[6] = await darkPool.getCurrentRoot();
      pi[7] = asset;
      pi[8] = leafWord(leaf);
      return pi;
    };
    const wdw = await (
      await darkPool
        .connect(admin)
        .withdraw("0x", await withdrawInputs(0xbb01n, 4n, 100n))
    ).wait();
    gas.withdraw = wdw!.gasUsed.toString();

    await (await darkPool.connect(pauser).pause()).wait();
    for (const [label, nf, leaf] of [
      ["hatchFirstInEpoch", 0xbb02n, 5n],
      ["hatchSameWindow", 0xbb03n, 6n],
    ] as const) {
      try {
        const rc = await (
          await darkPool
            .connect(admin)
            .withdraw("0x", await withdrawInputs(nf, leaf, 40n))
        ).wait();
        gas[label] = rc!.gasUsed.toString();
      } catch (err) {
        gas[label] =
          `reverted: ${err instanceof Error ? err.message.slice(0, 120) : String(err)}`;
      }
    }
    await (await darkPool.connect(admin).unpause()).wait();
    const [ox, oy] = mulPointEscalar(Base8, 7n);
    const memoIds: string[] = [];
    for (const salt of [1n, 2n]) {
      const rc = await (
        await darkPool
          .connect(admin)
          .publicTransfer(ox, oy, await token.getAddress(), 10n, 0n, salt)
      ).wait();
      for (const log of rc!.logs) {
        const parsed = darkPool.interface.parseLog(log);
        if (parsed?.name === "NewPublicMemo") memoIds.push(parsed.args.memoId);
      }
    }
    const claim = async (memoId: string, leaf: bigint) => {
      const pi = new Array<string>(13).fill(b32(0n));
      pi[0] = memoId;
      pi[1] = b32(COMPLIANCE_PK[0]);
      pi[2] = b32(COMPLIANCE_PK[1]);
      pi[4] = leafWord(leaf);
      return (await (
        await darkPool.connect(user).publicClaim("0x", pi)
      ).wait())!.gasUsed;
    };
    gas.publicClaim = (await claim(memoIds[0], 7n)).toString();
    await (await darkPool.connect(pauser).pause()).wait();
    try {
      gas.publicClaimSoftPaused = (await claim(memoIds[1], 8n)).toString();
    } catch (err) {
      gas.publicClaimSoftPaused = `reverted: ${err instanceof Error ? err.message.slice(0, 120) : String(err)}`;
    }
    console.log(`EXIT_GAS ${JSON.stringify(gas)}`);
  });
});
