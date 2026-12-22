import { expect } from "chai";
import { ethers } from "hardhat";
import type { ContractTransactionResponse } from "ethers";
import type {
  PairControllerHarness,
  VerifierGasProbe,
} from "../../typechain-types";
import { keySpender } from "../helpers/noteActions";
import {
  KAGE_VERIFIER,
  deployKageChain,
  govern,
  pairPreflight,
  payee,
  proveSwap,
  registerKageCall,
} from "./kageChain";
import { NO_BOUND } from "../helpers/settlementFixtures";
import { deployVerifierAddress } from "../helpers/verifiers";

// Standalone and env-gated: GAS_BENCH=1 npx hardhat test test/kage/KageSettlementGas.bench.ts.
const run = process.env.GAS_BENCH ? describe : describe.skip;

const INTRINSIC = 21_000n;
// Ceilings, not targets: one real swap on a fresh pool (the two inputs at leaves 1 and 2, the six outputs at 3 to 8),
// measured on the hardhat network plus 1%, rounded up to the next thousand (settleSwap 1,357,003, module checks
// 29,138, verify 875,726, pool settle 381,007). The verifier runs twice, once per side of 34 words. Proof bytes differ
// per run and calldata prices zero and nonzero bytes differently, so a figure moves by a few hundred gas. A breach is a
// regression to explain and re-pin deliberately, never a budget to widen.
const GAS_CEILING = {
  settleSwap: 1_371_000,
  moduleChecks: 30_000,
  verify: 885_000,
  poolSettle: 385_000,
};

function calldataGas(data: string): bigint {
  let gas = 0n;
  for (const b of ethers.getBytes(data)) gas += b === 0 ? 4n : 16n;
  return gas;
}

async function measure(tx: Promise<ContractTransactionResponse>) {
  const sent = await tx;
  const receipt = await sent.wait();
  const total = receipt!.gasUsed;
  const calldata = calldataGas(sent.data);
  return { total, calldata, execution: total - INTRINSIC - calldata };
}

run("Benchmark: KageSettlement.settleSwap gas breakdown", function () {
  this.timeout(1_800_000);

  it("splits a real settleSwap into calldata, the module's checks, the pool's settle and the verifier", async function () {
    const chain = await deployKageChain(0x6b6167n);
    const taker = await keySpender(0x7a6e6n, 0x87a6e6n);
    const maker = await keySpender(0x6d616b8n, 0x86d616b8n);
    const swap = await proveSwap(chain, {
      taker: await chain.rp.landDeposit("taker", taker, 100n),
      maker: await chain.rp.landDeposit("maker", maker, 80n, chain.assetB),
      giveValue: 60n,
      receivedValue: 50n,
      takerFee: 2n,
      makerFee: 3n,
      solver: await payee(0x5011e6n, 0x85011e6n),
    });
    await govern(chain, await registerKageCall(chain, swap));
    const harness = (await (
      await ethers.getContractFactory("PairControllerHarness")
    ).deploy(chain.rp.addresses.pool)) as unknown as PairControllerHarness;
    // A pair verifier serves one module, so the harness gets its own copy of the Kage verifier.
    const harnessVerifier = await deployVerifierAddress(KAGE_VERIFIER);
    const { a, b, other } = pairPreflight(swap);
    await govern(
      chain,
      chain.registry.interface.encodeFunctionData("registerPairModule", [
        await harness.getAddress(),
        harnessVerifier,
        NO_BOUND,
        NO_BOUND,
        a,
        b,
        other,
      ]),
    );
    const probe = (await (
      await ethers.getContractFactory("VerifierGasProbe")
    ).deploy()) as unknown as VerifierGasProbe;
    let verify = 0n;
    for (const s of [a, b])
      verify += await probe.measure(
        chain.kageVerifier,
        s.proof,
        s.publicInputs,
      );

    const snapshot = await ethers.provider.send("evm_snapshot", []);
    const pool = await measure(harness.settlePair(a, b));
    await ethers.provider.send("evm_revert", [snapshot]);
    const real = await measure(
      chain.settlement.settleSwap(swap.taker, swap.maker),
    );
    expect(await chain.rp.pool.getNextLeafIndex()).to.equal(9n);

    const moduleChecks = real.execution - pool.execution;
    const poolSettle = pool.execution - verify;
    const rows: [string, bigint][] = [
      ["settleSwap total (real proofs, outputs at leaves 3..8)", real.total],
      ["  intrinsic", INTRINSIC],
      ["  calldata (two proofs of 34 public words each)", real.calldata],
      ["  execution", real.execution],
      ["module checks (settleSwap exec - bare settlePair exec)", moduleChecks],
      ["verify (both sides, measured in a probe)", verify],
      ["pool settle without verify (bare settlePair - verify)", poolSettle],
    ];
    console.log(
      "\n" +
        rows
          .map(([k, v]) => `| ${k.padEnd(56)} | ${v.toString().padStart(9)} |`)
          .join("\n"),
    );
    expect(moduleChecks > 0n && verify > 0n && poolSettle > 0n).to.equal(true);
    const ceilings: [string, bigint, number][] = [
      ["settleSwap total", real.total, GAS_CEILING.settleSwap],
      ["module checks", moduleChecks, GAS_CEILING.moduleChecks],
      ["verify", verify, GAS_CEILING.verify],
      ["pool settle without verify", poolSettle, GAS_CEILING.poolSettle],
    ];
    for (const [label, used, ceiling] of ceilings) {
      expect(Number(used)).to.be.at.most(
        ceiling,
        `${label} gas regressed past its pinned ceiling`,
      );
    }
    expect(real.total).to.equal(INTRINSIC + real.calldata + real.execution);
  });
});
